using System;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace FxSsh.Tests.Services
{
    /// <summary>
    /// The client end of a session that has not exchanged keys. Until then
    /// packets are plaintext, so a test can check what reaches the wire.
    /// </summary>
    internal sealed class PlaintextPeer : IDisposable
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

        private readonly Session _session;
        private readonly NetworkStream _stream;

        private PlaintextPeer(Session session, Socket clientSocket)
        {
            _session = session;
            _stream = new NetworkStream(clientSocket, ownsSocket: false);
        }

        /// <summary>Starts the session and reads its version line.</summary>
        public static async Task<PlaintextPeer> StartAsync(Session session, Socket clientSocket)
        {
            _ = session.StartAsync();
            var peer = new PlaintextPeer(session, clientSocket);
            while ((await peer.ReadAsync(1))[0] != (byte)'\n')
            {
            }
            return peer;
        }

        /// <summary>Reads one packet and returns its payload, message number first.</summary>
        public async Task<byte[]> ReadPayloadAsync()
        {
            var length = BinaryPrimitives.ReadInt32BigEndian(await ReadAsync(4));
            var packet = await ReadAsync(length);
            return packet[1..^packet[0]];
        }

        /// <summary>Sends the client version line, which lets the session read packets.</summary>
        public Task SendVersionAsync()
            => _stream.WriteAsync(Encoding.ASCII.GetBytes("SSH-2.0-Test\r\n")).AsTask();

        public Task SendPayloadAsync(byte[] payload)
        {
            var padding = 8 - (5 + payload.Length) % 8;
            if (padding < 4)
                padding += 8;
            var packet = new byte[5 + payload.Length + padding];
            BinaryPrimitives.WriteInt32BigEndian(packet, packet.Length - 4);
            packet[4] = (byte)padding;
            payload.CopyTo(packet, 5);
            return _stream.WriteAsync(packet).AsTask();
        }

        public void Dispose()
        {
            _session.Disconnect();
            _stream.Dispose();
        }

        private async Task<byte[]> ReadAsync(int count)
        {
            var buffer = new byte[count];
            await _stream.ReadExactlyAsync(buffer).AsTask().WaitAsync(Timeout);
            return buffer;
        }
    }
}
