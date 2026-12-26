using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FxSsh;
using FxSsh.Logging;
using FxSsh.Messages.Connection;
using FxSsh.Services;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace FxSsh.Tests.Services
{
    /// <summary>
    /// Exercises the reverse-forwarding TCP listener end to end over a real
    /// loopback socket: accept, forwarded-channel bridge in both directions,
    /// teardown events and listener disposal.
    /// </summary>
    [TestClass]
    public sealed class PortForwardingServiceTests
    {
        private Socket _clientSocket = null!;
        private Socket _serverSocket = null!;
        private Session _session = null!;
        private ConnectionService _connection = null!;

        [TestInitialize]
        public void CreateSessionOverSocketPair()
        {
            Log.Configure(new LogOptions { MinLevel = LogLevel.Trace, Sink = new ConsoleLogSink() });

            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);

            _clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            _clientSocket.Connect(listener.LocalEndPoint!);
            _serverSocket = listener.Accept();

            _session = new Session(_serverSocket, new Dictionary<string, string>(), "SSH-2.0-FxSsh-Test");
            _connection = new ConnectionService(_session, new UserAuthArgs(_session));
        }

        [TestCleanup]
        public void DisposeSockets()
        {
            _clientSocket.Dispose();
            _serverSocket.Dispose();
        }

        private sealed class PendingChannel : Channel
        {
            public PendingChannel(ConnectionService connectionService, uint serverChannelId)
                : base(connectionService, serverChannelId)
            {
            }
        }

        private static int GetFreePort()
        {
            using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)probe.LocalEndPoint!).Port;
        }

        /// <summary>
        /// Probed free ports occasionally collide with parallel tests; retry
        /// the bind on SocketException.
        /// </summary>
        private static PortForwardingService StartOnFreePort(Func<string, uint, string, uint, Channel> factory, out int port)
        {
            for (var attempt = 0; ; attempt++)
            {
                var candidate = GetFreePort();
                var service = new PortForwardingService("127.0.0.1", (uint)candidate, factory);
                try
                {
                    service.Start();
                    port = candidate;
                    return service;
                }
                catch (SocketException) when (attempt < 10)
                {
                    Thread.Sleep(50);
                }
            }
        }

        private static async Task<Socket> ConnectAsync(int port)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromSeconds(5));
            return socket;
        }

        [TestMethod]
        public async Task Bridge_relays_channel_data_to_the_tcp_client()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            Channel? forwarded = null;

            var service = StartOnFreePort((addr, port, oip, oport) =>
            {
                var channel = new PendingChannel(_connection, 0);
                forwarded = channel;
                factoryCalled.TrySetResult((addr, port, oip, oport) != default);
                return channel;
            }, out var freePort);
            Assert.AreEqual("127.0.0.1", service.BoundAddress);
            Assert.AreEqual(freePort, (int)service.BoundPort);

            using var client = await ConnectAsync(freePort);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // BridgeAsync hooks the channel right after the factory returns;
            // give the accept loop a moment to finish that wiring.
            await Task.Delay(300);

            forwarded!.OnConfirmed(1, peerInitialWindowSize: 2097152, peerMaximumPacketSize: 32768);

            // Channel -> TCP: data the peer sends into the forwarded channel
            // must reach the local TCP client. (Driven via OnData - the
            // internal entry point ConnectionService calls.)
            var reply = Encoding.ASCII.GetBytes("pf-pong");
            forwarded.OnData(reply);
            var buffer = new byte[reply.Length];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = await client.ReceiveAsync(buffer.AsMemory(total), SocketFlags.None)
                    .AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                if (read == 0)
                    break;
                total += read;
            }

            CollectionAssert.AreEqual(reply, buffer[..total]);
            service.Dispose();
        }

        [TestMethod]
        public async Task Forwarded_channel_burst_is_not_dropped_while_the_tcp_client_reads_slowly()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            Channel? forwarded = null;

            var service = StartOnFreePort((_, _, _, _) =>
            {
                forwarded = new PendingChannel(_connection, 0);
                factoryCalled.TrySetResult(true);
                return forwarded;
            }, out var freePort);

            using var client = await ConnectAsync(freePort);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded!.OnConfirmed(1, 2097152, 32768);

            // Give BridgeAsync time to attach the channel handlers.
            await Task.Delay(300);

            var closed = new TaskCompletionSource<Channel>();
            service.ForwardedChannelClosed += (_, ch) => closed.TrySetResult(ch);

            var payload = new byte[4 * 1024 * 1024];
            for (var i = 0; i < payload.Length; i++)
                payload[i] = (byte)('A' + i % 26);

            // The client does not read yet, so the 16-slot queue and the
            // socket buffer fill. The old TryWrite path dropped the bridge
            // here; the queued path only applies backpressure.
            for (var offset = 0; offset < payload.Length; offset += 32 * 1024)
                forwarded.OnData(payload.AsMemory(offset, Math.Min(32 * 1024, payload.Length - offset)));

            await Task.Delay(300);
            Assert.IsFalse(closed.Task.IsCompleted, "a transient full queue must not close the bridge");

            var received = new byte[payload.Length];
            var total = 0;
            while (total < received.Length)
            {
                var read = await client.ReceiveAsync(received.AsMemory(total), SocketFlags.None)
                    .AsTask()
                    .WaitAsync(TimeSpan.FromSeconds(30));
                if (read == 0)
                    break;
                total += read;
            }

            CollectionAssert.AreEqual(payload, received[..total]);
            service.Dispose();
        }

        [TestMethod]
        public async Task Channel_opened_while_the_listener_is_disposed_is_closed()
        {
            // cancel-tcpip-forward can dispose the listener between the
            // CHANNEL_OPEN and the bridge. The peer has an open channel by
            // then and must be told that it is gone.
            PortForwardingService service = null!;
            var opened = new TaskCompletionSource<Channel>();
            service = StartOnFreePort((_, _, _, _) =>
            {
                var channel = new PendingChannel(_connection, 0);
                service.Dispose();
                opened.TrySetResult(channel);
                return channel;
            }, out var freePort);

            using var client = await ConnectAsync(freePort);
            var forwarded = await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded.OnConfirmed(1, 2097152, 32768);

            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            while (!forwarded.ServerClosed && DateTime.UtcNow < deadline)
                await Task.Delay(20);
            Assert.IsTrue(forwarded.ServerClosed, "the orphaned channel was never closed");
        }

        [TestMethod]
        public async Task Tcp_client_bytes_are_forwarded_into_the_channel()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            Channel? forwarded = null;

            var service = StartOnFreePort((_, _, _, _) =>
            {
                forwarded = new PendingChannel(_connection, 0);
                factoryCalled.TrySetResult(true);
                return forwarded;
            }, out var freePort);

            using var client = await ConnectAsync(freePort);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded!.OnConfirmed(1, 2097152, 32768);

            // TCP -> channel pump: bytes must reach SendDataAsync without
            // blocking or erroring (the session send queue absorbs them).
            await client.SendAsync(Encoding.ASCII.GetBytes("pf-ping"), SocketFlags.None);
            await Task.Delay(300);

            Assert.IsFalse(forwarded.ServerMarkedEof);
            service.Dispose();
        }

        [TestMethod]
        public async Task Client_disconnect_closes_the_bridge_and_raises_events()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            Channel? forwarded = null;

            var service = StartOnFreePort((_, _, _, _) =>
            {
                forwarded = new PendingChannel(_connection, 0);
                factoryCalled.TrySetResult(true);
                return forwarded;
            }, out var freePort);

            using var client = await ConnectAsync(freePort);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded!.OnConfirmed(1, 2097152, 32768);

            var closed = new TaskCompletionSource<Channel>();
            service.ForwardedChannelClosed += (_, ch) => closed.TrySetResult(ch);

            client.Shutdown(SocketShutdown.Both);
            client.Close();
            await WaitUntilAsync(() => forwarded.ServerMarkedEof, "bridge must send EOF on the channel");

            // A closed client looks like a half-closed one until the peer has
            // finished too, so the bridge waits for the peer's answer.
            forwarded.OnEof();
            var closedChannel = await closed.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.AreSame(forwarded, closedChannel);
            Assert.IsTrue(forwarded.ServerClosed, "bridge must close the channel");
            service.Dispose();
        }

        [TestMethod]
        public async Task Force_closed_channel_tears_down_the_bridged_socket()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            Channel? forwarded = null;

            var service = StartOnFreePort((_, _, _, _) =>
            {
                forwarded = new PendingChannel(_connection, 0);
                factoryCalled.TrySetResult(true);
                return forwarded;
            }, out var freePort);

            using var client = await ConnectAsync(freePort);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded!.OnConfirmed(1, 2097152, 32768);
            await Task.Delay(300); // let the bridge wire up

            // A rejected open / session teardown force-closes the channel
            // without a CHANNEL_CLOSE exchange; the local socket must still
            // be released.
            forwarded.ForceClose();

            var buffer = new byte[16];
            var read = await client.ReceiveAsync(buffer, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.AreEqual(0, read);
            service.Dispose();
        }

        /// <summary>
        /// Starts a listener and connects a TCP client to it, returning once
        /// the forwarded channel is confirmed.
        /// </summary>
        private async Task<(PortForwardingService Service, Socket Client, Channel Channel)> OpenBridgeAsync()
        {
            var opened = new TaskCompletionSource<Channel>();
            var service = StartOnFreePort((_, _, _, _) =>
            {
                var channel = new PendingChannel(_connection, 0);
                opened.TrySetResult(channel);
                return channel;
            }, out var port);

            var client = await ConnectAsync(port);
            var forwarded = await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Task.Delay(300); // let the bridge wire up
            forwarded.OnConfirmed(1, 2097152, 32768);
            return (service, client, forwarded);
        }

        private static async Task<byte[]> ReadToEndAsync(Socket socket)
        {
            var received = new List<byte>();
            var buffer = new byte[1024];
            int read;
            while ((read = await socket.ReceiveAsync(buffer, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(5))) > 0)
                received.AddRange(buffer.AsSpan(0, read));
            return received.ToArray();
        }

        private static async Task WaitUntilAsync(Func<bool> condition, string message)
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            while (!condition() && DateTime.UtcNow < deadline)
                await Task.Delay(20);
            Assert.IsTrue(condition(), message);
        }

        /// <summary>RFC 4254 section 5.3: EOF means no more data will be sent in that direction.</summary>
        [TestMethod]
        public async Task Peer_eof_reaches_the_tcp_client_after_the_data()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                forwarded.OnData(new byte[] { 1, 2, 3 });
                forwarded.OnEof();

                CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, await ReadToEndAsync(client));

                // Only that direction has ended: the client can still send.
                for (var i = 0; i < 3; i++)
                {
                    var window = forwarded.ClientWindowSize;
                    await client.SendAsync(new byte[] { 4 }, SocketFlags.None);
                    await WaitUntilAsync(() => forwarded.ClientWindowSize < window, "client data was not forwarded after the peer's EOF");
                }
            }
        }

        /// <summary>RFC 4254 section 5.3: after an EOF, data may still flow in the other direction.</summary>
        [TestMethod]
        public async Task Peer_data_still_reaches_a_half_closed_tcp_client()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                await client.SendAsync(new byte[] { 1 }, SocketFlags.None);
                client.Shutdown(SocketShutdown.Send);
                await WaitUntilAsync(() => forwarded.ServerMarkedEof, "the client's FIN was not forwarded as EOF");

                await Task.Delay(300);
                forwarded.OnData(new byte[] { 7, 8, 9 });
                forwarded.OnEof();

                CollectionAssert.AreEqual(new byte[] { 7, 8, 9 }, await ReadToEndAsync(client));
            }
        }

        /// <summary>RFC 4254 section 5.3: either party ends a finished channel with CLOSE.</summary>
        [TestMethod]
        public async Task Channel_is_closed_once_both_directions_have_ended()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                client.Shutdown(SocketShutdown.Send);
                forwarded.OnEof();

                await WaitUntilAsync(() => forwarded.ServerClosed, "the finished channel was never closed");
            }
        }

        /// <summary>RFC 4254 section 5.3: a received CLOSE must be answered with a CLOSE.</summary>
        [TestMethod]
        public async Task Peer_close_is_answered_and_closes_the_tcp_client()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                forwarded.OnData(new byte[] { 1, 2, 3 });
                forwarded.OnClose();

                CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, await ReadToEndAsync(client));
                await WaitUntilAsync(() => forwarded.IsForceClosed, "the peer's CLOSE was never answered");
            }
        }

        [TestMethod]
        public async Task Peer_close_unblocks_and_answers_even_when_tcp_client_stops_reading()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                service.CloseDrainTimeout = TimeSpan.FromMilliseconds(300);
                client.ReceiveBufferSize = 4096;

                var chunk = new byte[32 * 1024];
                for (var i = 0; i < 64; i++)
                    forwarded.OnData(chunk);

                await Task.Delay(100);
                forwarded.OnClose();

                await WaitUntilAsync(() => forwarded.IsForceClosed,
                    "peer CLOSE must be answered even when the TCP client is not reading");
            }
        }

        [TestMethod]
        public async Task Peer_close_waits_for_a_tcp_client_that_reads_slowly()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            using (client)
            {
                service.CloseDrainTimeout = TimeSpan.FromMilliseconds(500);
                client.ReceiveBufferSize = 64 * 1024;

                var chunk = new byte[32 * 1024];
                for (var i = 0; i < 224; i++)
                    forwarded.OnData(chunk);
                forwarded.OnClose();

                // At 4 MiB/s, reading everything takes several times the timeout.
                var buffer = new byte[32 * 1024];
                var total = 0;
                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    int read;
                    while ((read = await client.ReceiveAsync(buffer, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(5))) > 0)
                    {
                        total += read;
                        while (total > elapsed.ElapsedMilliseconds * 4096)
                            await Task.Delay(10);
                    }
                }
                catch (SocketException)
                {
                }

                Assert.AreEqual(224 * chunk.Length, total);
            }
        }

        [TestMethod]
        public async Task Channel_opened_while_the_listener_is_disposed_sends_only_close()
        {
            using var peer = await PlaintextPeer.StartAsync(_session, _clientSocket);
            PortForwardingService service = null!;
            var opened = new TaskCompletionSource<Channel>();
            service = StartOnFreePort((_, _, _, _) =>
            {
                var channel = new PendingChannel(_connection, 0);
                service.Dispose();
                opened.TrySetResult(channel);
                return channel;
            }, out var port);

            using var client = await ConnectAsync(port);
            var forwarded = await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
            forwarded.OnConfirmed(1, 2097152, 32768);

            var payload = await peer.ReadPayloadAsync();
            Assert.AreEqual(ChannelCloseMessage.MessageNumber, payload[0]);
        }

        [TestMethod]
        public async Task Reset_tcp_client_closes_the_channel()
        {
            var (service, client, forwarded) = await OpenBridgeAsync();
            using (service)
            {
                client.LingerState = new LingerOption(true, 0);
                client.Dispose();

                await WaitUntilAsync(() => forwarded.ServerClosed, "the channel outlived its TCP connection");
            }
        }

        /// <summary>RFC 4254 section 7.1: "localhost" and "" cover every supported protocol family.</summary>
        [TestMethod]
        public async Task Localhost_listener_accepts_ipv4_and_ipv6()
        {
            if (!Socket.OSSupportsIPv6)
                Assert.Inconclusive("IPv6 is not available");

            var opened = System.Threading.Channels.Channel.CreateUnbounded<string>();
            using var service = new PortForwardingService("localhost", 0, (_, _, originator, _) =>
            {
                opened.Writer.TryWrite(originator);
                return null!;
            });
            service.Start();

            foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                using var client = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                await client.ConnectAsync(address, (int)service.BoundPort).WaitAsync(TimeSpan.FromSeconds(5));
                Assert.AreEqual(address.ToString(),
                    await opened.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
            }
        }

        [TestMethod]
        public async Task Null_factory_drops_the_tcp_connection()
        {
            var factoryCalled = new TaskCompletionSource<bool>();
            var service = StartOnFreePort((_, _, _, _) =>
            {
                factoryCalled.TrySetResult(true);
                return null!;
            }, out var port);

            using var client = await ConnectAsync(port);
            await factoryCalled.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // The service closes the socket right after dropping the channel.
            var buffer = new byte[16];
            var read = await client.ReceiveAsync(buffer, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.AreEqual(0, read);
            service.Dispose();
        }

        [TestMethod]
        public void Port_zero_binds_an_os_assigned_port()
        {
            using var service = new PortForwardingService("127.0.0.1", 0, (_, _, _, _) => null!);
            service.Start();

            Assert.IsTrue(service.BoundPort > 0);
            service.Dispose();
        }

        [TestMethod]
        public async Task Dispose_stops_the_listener()
        {
            var service = StartOnFreePort((_, _, _, _) => null!, out var port);

            service.Dispose();
            service.Dispose(); // idempotent

            await Assert.ThrowsExactlyAsync<SocketException>(
                async () => await ConnectAsync(port).WaitAsync(TimeSpan.FromSeconds(3)));
        }

        [TestMethod]
        public void Constructor_rejects_out_of_range_port()
        {
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(
                () => new PortForwardingService("127.0.0.1", (uint)ushort.MaxValue + 1, (_, _, _, _) => null!));
        }
    }
}
