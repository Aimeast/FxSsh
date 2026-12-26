using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using FxSsh.Logging;

namespace FxSsh.Services
{
    /// <summary>
    /// Server-side reverse port forwarding (RFC 4254 section 7).
    ///
    /// Bound to a single (address, port) endpoint requested by the peer via
    /// SSH_MSG_GLOBAL_REQUEST "tcpip-forward". Each inbound TCP connection is
    /// reported back to the peer via SSH_MSG_CHANNEL_OPEN "forwarded-tcpip"
    /// through the supplied channel-open factory; the peer then speaks SSH
    /// channel data into the forwarded socket. Closing the service (via
    /// "cancel-tcpip-forward" or session teardown) stops the listener and
    /// tears down any in-flight forwarded channels.
    ///
    /// The accept loop and both bridge pumps are fully async (AcceptSocketAsync /
    /// ReceiveAsync / SendAsync / Channel.SendDataAsync): no thread is blocked
    /// on socket I/O, so thousands of forwarded connections do not consume a
    /// thread each.
    /// </summary>
    public sealed class PortForwardingService : IDisposable
    {
        private readonly IPEndPoint _endpoint;
        private readonly IPAddress _ipv6Address;
        private readonly Func<string, uint, string, uint, Channel> _openForwardedChannel;
        private readonly TcpListener _listener;
        private TcpListener _ipv6Listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly List<(Channel channel, Socket socket)> _bridges = [];
        private readonly object _bridgeLocker = new();
        private int _disposed;

        /// <summary>Bound host the listener actually used (may differ from requested when host was empty).</summary>
        public string BoundAddress { get; }

        /// <summary>Bound port the listener actually used (RFC 4254: when the requested port is 0, the OS-assigned port).</summary>
        public uint BoundPort { get; private set; }

        /// <summary>
        /// How long a TCP client may stop reading before the bridge gives up
        /// on delivering the rest of the data of a channel the peer closed.
        /// </summary>
        internal TimeSpan CloseDrainTimeout { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>Raised (best-effort) when a forwarded channel is torn down because the peer closed it or the listener stopped.</summary>
        public event EventHandler<Channel> ForwardedChannelClosed;

        /// <summary>
        /// Initializes a new instance of the <see cref="PortForwardingService"/> class
        /// for one reverse-forwarded (address, port) endpoint.
        /// </summary>
        /// <param name="address">Bind address as requested by the peer. Empty/null selects every address and "localhost" every
        /// loopback address, on IPv4 and, where available, IPv6.</param>
        /// <param name="port">Bind port. 0 lets the OS choose; the chosen port is exposed via BoundPort.</param>
        /// <param name="openForwardedChannel">Factory that opens an outbound forwarded-tcpip channel
        /// and returns the Channel handle. Receives (boundAddress, boundPort, originatorIP, originatorPort).</param>
        public PortForwardingService(string address, uint port,
            Func<string, uint, string, uint, Channel> openForwardedChannel)
        {
            if (port > ushort.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(port));

            _openForwardedChannel = openForwardedChannel
                ?? throw new ArgumentNullException(nameof(openForwardedChannel));

            // The two symbolic addresses cover both protocol families; an
            // explicit one, including 0.0.0.0, covers only its own.
            (var ip, _ipv6Address) = address switch
            {
                null or "" => (IPAddress.Any, IPAddress.IPv6Any),
                _ when address.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                    => (IPAddress.Loopback, IPAddress.IPv6Loopback),
                _ => (IPAddress.Parse(address), null),
            };
            _endpoint = new IPEndPoint(ip, (int)port);
            BoundAddress = ip.ToString();
            // BoundPort is set after Start() resolves the OS-assigned port.

            _listener = new TcpListener(_endpoint);
        }

        /// <summary>
        /// Starts the TCP listener and its asynchronous accept loop. When the
        /// requested port was 0, the OS-assigned port is published via
        /// <see cref="BoundPort"/> so it can be reported back to the peer.
        /// </summary>
        public void Start()
        {
            Bind();
            BeginAccept();
        }

        /// <summary>
        /// Binds the listener without accepting yet, so that the forward reply
        /// can be sent before any channel is opened. Connections made in the
        /// meantime wait in the listener's backlog.
        /// </summary>
        internal void Bind()
        {
            _listener.Start();
            BoundPort = (uint)((IPEndPoint)_listener.LocalEndpoint).Port;
            Log.Info($"Forwarding listener bound at {BoundAddress}:{BoundPort}.");

            if (_ipv6Address != null && Socket.OSSupportsIPv6)
                BindIPv6();
        }

        /// <summary>
        /// Listens on the same port over IPv6. A host without a usable IPv6
        /// address, or with the port taken there, still forwards over IPv4.
        /// </summary>
        private void BindIPv6()
        {
            var listener = new TcpListener(_ipv6Address, (int)BoundPort);
            try
            {
                listener.Server.DualMode = false;
                listener.Start();
                _ipv6Listener = listener;
                Log.Info($"Forwarding listener bound at [{_ipv6Address}]:{BoundPort}.");
            }
            catch (SocketException ex)
            {
                listener.Dispose();
                Log.Warn($"Forwarding listener could not bind [{_ipv6Address}]:{BoundPort}: {ex.Message}");
            }
        }

        /// <summary>Starts accepting connections on a bound listener.</summary>
        internal void BeginAccept()
        {
            _ = AcceptLoopAsync(_listener);
            if (_ipv6Listener != null)
                _ = AcceptLoopAsync(_ipv6Listener);
        }

        private async Task AcceptLoopAsync(TcpListener listener)
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    Socket client;
                    try
                    {
                        client = await listener.AcceptSocketAsync(_cts.Token);
                    }
                    catch (OperationCanceledException) { break; }
                    catch (ObjectDisposedException) { break; }
                    catch (SocketException ex)
                    {
                        if (_cts.IsCancellationRequested)
                            break;

                        // A transient accept failure (for example EMFILE)
                        // must not permanently disable the listener.
                        Log.Warn($"Forwarding accept failed for {BoundAddress}:{BoundPort}: {ex.Message}");
                        try
                        {
                            await Task.Delay(100, _cts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        continue;
                    }

                    var remote = (IPEndPoint)client.RemoteEndPoint;

                    // Open an outbound forwarded-tcpip channel to the peer. The
                    // factory is responsible for sending SSH_MSG_CHANNEL_OPEN and
                    // returning the Channel handle. If the peer rejects, drop the
                    // TCP connection silently.
                    Channel channel;
                    try
                    {
                        channel = _openForwardedChannel(BoundAddress, BoundPort,
                            remote.Address.ToString(), (uint)remote.Port);
                    }
                    catch
                    {
                        Log.Warn($"Forwarded channel open failed for {remote}; dropping TCP connection.");
                        try { client.Close(); } catch { }
                        continue;
                    }

                    if (channel == null)
                    {
                        try { client.Close(); } catch { }
                        continue;
                    }

                    _ = BridgeAsync(channel, client);
                }
            }
            catch (ObjectDisposedException)
            {
                // Dispose() stopped the listener while this loop was waiting.
            }
            catch (Exception ex)
            {
                Log.Fail($"Forwarding accept loop failed for {BoundAddress}:{BoundPort}: {ex.Message}");
            }
        }

        /// <summary>
        /// Wire a forwarded channel to a socket with two async pumps:
        /// channel->socket (send queue consumed by an async sender) and
        /// socket->channel (async receive loop feeding Channel.SendDataAsync).
        /// No thread is blocked on socket I/O, and no path blocks the SSH
        /// message loop: when the local TCP peer cannot keep up, the bounded
        /// queue is full and the bridge is torn down instead of stalling the
        /// whole session.
        /// </summary>
        private async Task BridgeAsync(Channel channel, Socket socket)
        {
            // The channel DataReceived callback runs on the SSH
            // ConnectionService.MessageLoop task. The incoming
            // ReadOnlyMemory is a slice over the SSH receive buffer, which is
            // recycled by the next ReceiveMessage, so the bytes are copied
            // into an ArrayPool rental owned by PooledMemoryOwner and disposed
            // by the send pump after SendAsync.
            //
            // The queue is bounded and TryWrite is non-blocking: a slow local
            // TCP peer must not freeze the single SSH message loop (which
            // would stall every other channel too). Data is queued through a
            // serialized pending chain because the SSH window is replenished
            // as soon as OnData returns; the chain's bytes are capped below so
            // a stalled local socket cannot grow it without bound.
            const int MaximumPendingBytes = 8 * 1024 * 1024;
            var pendingBytes = 0L;
            var sendQueue = System.Threading.Channels.Channel.CreateBounded<ChannelDataLease>(new BoundedChannelOptions(16)
            {
                SingleReader = true,
                FullMode = BoundedChannelFullMode.Wait,
            });

            var bridgeClosed = 0;
            void CloseBridge(bool closeChannel = false)
            {
                if (Interlocked.Exchange(ref bridgeClosed, 1) != 0)
                    return;

                sendQueue.Writer.TryComplete();
                try { socket.Shutdown(SocketShutdown.Both); } catch { }
                try { socket.Close(); } catch { }
                if (closeChannel)
                {
                    // Overload abort: tell the peer the channel is gone
                    // instead of leaving it half-open until session teardown.
                    _ = CloseChannelAsync(channel, 1);
                }
            }

            // A force-closed channel (e.g. the peer rejected the forwarded
            // open) will never see a CHANNEL_CLOSE exchange - release the
            // bridged socket so the pump ends instead of lingering forever.
            // Subscribe before anything else can observe the channel: the
            // peer's CHANNEL_OPEN_FAILURE is processed on the message loop
            // and may land before this task even gets scheduled, and
            // ForceClose fires the event synchronously - subscribing later
            // would miss it.
            channel.ForceClosed += (_, _) => CloseBridge();

            if (channel.IsForceClosed)
            {
                // The open was rejected before the subscription above
                // existed, so the handler never ran. Release the socket and
                // skip the bridge entirely; nothing may be written on the
                // channel because the peer already removed it, and newer
                // OpenSSH clients answer packets for a nonexistent channel
                // with a protocol-error disconnect.
                Log.Debug($"Forwarded channel {channel.ServerChannelId} rejected before bridging; dropping the accepted socket.");
                CloseBridge();
                return;
            }

            Log.Debug($"Bridge established: channel {channel.ServerChannelId} <-> {socket.RemoteEndPoint}.");
            lock (_bridgeLocker)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    // CHANNEL_OPEN is already on its way to the peer, so the
                    // channel has to be closed along with the socket.
                    CloseBridge(closeChannel: true);
                    return;
                }
                _bridges.Add((channel, socket));
            }

            // Queue writes asynchronously and in order. The bounded channel
            // absorbs the interval before the send pump drains a chunk; the
            // pending-bytes cap bounds everything that has been accepted from
            // SSH but not yet handed to the local socket.
            var sendLocker = new object();
            var pendingSend = Task.CompletedTask;

            async Task EnqueueAfterAsync(Task previous, ChannelDataLease lease, int length)
            {
                try { await previous.ConfigureAwait(false); } catch { }

                try
                {
                    await sendQueue.Writer.WriteAsync(lease, _cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // Teardown completed the writer or cancelled the bridge.
                    lease.Dispose();
                }
                finally
                {
                    Interlocked.Add(ref pendingBytes, -length);
                }
            }

            async Task CompleteAfterAsync(Task pending)
            {
                try { await pending.ConfigureAwait(false); } catch { }
                sendQueue.Writer.TryComplete();
            }

            channel.LeaseReceived += (_, lease) =>
            {
                if (Volatile.Read(ref bridgeClosed) != 0 || _cts.IsCancellationRequested)
                {
                    lease.ReleaseIfNotRetained();
                    return;
                }

                var length = lease.Memory.Length;
                if (length == 0)
                {
                    lease.ReleaseIfNotRetained();
                    return;
                }

                var total = Interlocked.Add(ref pendingBytes, length);
                if (total > MaximumPendingBytes)
                {
                    Interlocked.Add(ref pendingBytes, -length);
                    lease.ReleaseIfNotRetained();
                    Log.Warn($"Forwarded channel {channel.ServerChannelId} backlog exceeded {MaximumPendingBytes} bytes; closing the bridge.");
                    CloseBridge(closeChannel: true);
                    return;
                }

                // Take ownership of the pooled receive buffer when possible;
                // a non-owning/test payload gets one pooled copy.
                lease.TryRetainOrCopy(out var owned);
                lock (sendLocker)
                    pendingSend = EnqueueAfterAsync(pendingSend, owned, length);
            };

            var sentBytes = 0L;

            async Task PumpToSocketAsync()
            {
                if (await SendLoopAsync(sendQueue, socket,
                    sent => Interlocked.Add(ref sentBytes, sent)).ConfigureAwait(false))
                {
                    // Pass the end of the peer's data on as a FIN. The client
                    // may still be sending, so the other direction stays open.
                    try { socket.Shutdown(SocketShutdown.Send); } catch { }
                }
                else
                {
                    // The socket is unusable; closing it ends the other pump.
                    CloseBridge();
                }
            }

            var sendTask = PumpToSocketAsync();

            // Stop accepting new channel data only after every byte that was
            // already accepted from SSH has been enqueued; the send pump then
            // drains the queue, so the tail of the forwarded stream is never
            // truncated.
            Task EndOfPeerDataAsync()
            {
                Task pending;
                lock (sendLocker)
                    pending = pendingSend;

                return CompleteAfterAsync(pending);
            }

            async Task CloseAfterDrainAsync()
            {
                _ = EndOfPeerDataAsync();

                // A slow client still gets everything, but one that has
                // stopped reading must not hold back our own CLOSE.
                long previous;
                do
                {
                    previous = Interlocked.Read(ref sentBytes);
                    await sendTask.WaitAsync(CloseDrainTimeout)
                        .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                }
                while (!sendTask.IsCompleted && Interlocked.Read(ref sentBytes) != previous);

                CloseBridge();
            }

            // EOF ends one direction only; CLOSE ends both.
            channel.EofReceived += (_, _) => _ = EndOfPeerDataAsync();
            channel.CloseReceived += (_, _) => _ = CloseAfterDrainAsync();

            // Socket -> channel pump. The receive buffer is rented from the
            // SSH packet pool and returned once the pump ends, so a server
            // with thousands of forwarded bridges does not hold thousands of
            // dedicated 32 KiB heap arrays.
            const int ReadBufferSize = 1024 * 32;
            var clientFinished = false;
            var buf = SshBuffers.Packets.Rent(ReadBufferSize);
            try
            {
                // Socket.Connected is false once the send side is shut down, so
                // the end of the stream is left for ReceiveAsync to report.
                while (!_cts.IsCancellationRequested)
                {
                    int n;
                    try
                    {
                        n = await socket.ReceiveAsync(buf.AsMemory(0, ReadBufferSize), SocketFlags.None, _cts.Token);
                    }
                    catch (OperationCanceledException) { break; }
                    catch (SocketException) { break; }
                    catch (ObjectDisposedException) { break; }

                    if (n <= 0)
                    {
                        clientFinished = true;
                        break;
                    }
                    if (Log.IsEnabled(LogLevel.Trace))
                        Log.Trace($"Forwarding {n} bytes socket -> channel {channel.ServerChannelId}.");
                    await channel.SendDataAsync(buf.AsMemory(0, n));
                }
            }
            catch
            {
            }
            finally
            {
                SshBuffers.Packets.Return(buf);

                if (clientFinished)
                {
                    // The client has only finished sending. Tell the peer, then
                    // keep relaying the peer's data until it finishes as well;
                    // a force-closed channel or a dead socket ends the wait.
                    try { await channel.SendEofAsync().ConfigureAwait(false); } catch { }
                    await sendTask.ConfigureAwait(false);
                }

                CloseBridge();
                await sendTask.ConfigureAwait(false);

                lock (_bridgeLocker)
                    _bridges.Remove((channel, socket));

                await CloseChannelAsync(channel).ConfigureAwait(false);

                Log.Debug($"Bridge closed: channel {channel.ServerChannelId}.");
                ForwardedChannelClosed?.Invoke(this, channel);
            }
        }

        private static async Task CloseChannelAsync(Channel channel, uint? exitCode = null)
        {
            try
            {
                await channel.SendCloseAsync(exitCode).WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            }
            catch { }
        }

        /// <summary>
        /// Serialize socket.SendAsync over the channel->socket queue. Runs as
        /// a single async task so the ConnectionService message loop never
        /// blocks on the local TCP peer. Each pooled buffer is disposed after
        /// SendAsync returns the rental to the pool; a send failure (peer
        /// reset) stops the pump but the finally drains and disposes every
        /// still-queued rental so nothing leaks out of the pool. Completed
        /// writers are signalled so a producer cannot wait forever.
        /// </summary>
        /// <returns>True when the queue was completed and every byte was sent.</returns>
        private async Task<bool> SendLoopAsync(System.Threading.Channels.Channel<ChannelDataLease> sendQueue,
            Socket socket, Action<int> onSent)
        {
            try
            {
                await foreach (var lease in sendQueue.Reader.ReadAllAsync(_cts.Token))
                {
                    using (lease)
                    {
                        try
                        {
                            var memory = lease.Memory;
                            // SendAsync may accept fewer bytes than requested;
                            // a partial write must not silently truncate the
                            // forwarded stream.
                            var offset = 0;
                            while (offset < memory.Length)
                            {
                                var sent = await socket.SendAsync(memory[offset..], SocketFlags.None, _cts.Token);
                                if (sent <= 0)
                                    throw new SocketException((int)SocketError.ConnectionReset);
                                offset += sent;
                                onSent(sent);
                            }
                        }
                        catch
                        {
                            // Single send failure (peer reset) is tolerated by
                            // stopping the pump; the finally below drains the
                            // remaining queue. Without this inner catch a
                            // failure would kill the whole pump and strand the
                            // queued rentals.
                            return false;
                        }
                    }
                }

                return true;
            }
            catch (Exception)
            {
                // ReadAllAsync failed (socket closed/canceled); drain below.
                return false;
            }
            finally
            {
                // Unblock any producer waiting on the bounded queue: the pump
                // is gone, so further writes cannot be drained.
                sendQueue.Writer.TryComplete();

                // Dispose every pooled buffer still in the queue. ReadAllAsync
                // stops on cancellation/error, so without this the rentals
                // would be permanently withdrawn from the pool.
                while (sendQueue.Reader.TryRead(out var item))
                    item.Dispose();
            }
        }

        /// <summary>
        /// Stops the listener and closes every bridged TCP socket. Each bridge
        /// then closes its channel as it unwinds.
        /// </summary>
        public void Dispose()
        {
            // Atomic compare-and-set: concurrent teardown (session CloseService
            // plus cancel-tcpip-forward) must not run the cleanup twice or
            // dispose the CTS while bridge pumps still await its token.
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            Log.Debug($"Forwarding listener {BoundAddress}:{BoundPort} stopping.");
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _ipv6Listener?.Stop(); } catch { }

            lock (_bridgeLocker)
            {
                foreach (var (channel, socket) in _bridges.ToArray())
                {
                    try { socket.Close(); } catch { }
                    // The bridge sends CLOSE as it unwinds; do not ForceClose here.
                }
                _bridges.Clear();
            }

            // _cts is intentionally not disposed: bridge pump tasks may still
            // be unwinding from the cancellation and would throw
            // ObjectDisposedException while unregistering their token.
        }
    }
}
