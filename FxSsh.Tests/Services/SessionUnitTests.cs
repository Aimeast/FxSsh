using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using FxSsh;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace FxSsh.Tests.Services
{
    /// <summary>
    /// Session behaviour that does not require a protocol handshake:
    /// construction guards, lifecycle guards, keepalive configuration and
    /// disconnect idempotency.
    /// </summary>
    [TestClass]
    public sealed class SessionUnitTests
    {
        private static (Socket Client, Socket Server) CreateSocketPair()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);

            var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(listener.LocalEndPoint!);
            var server = listener.Accept();
            return (client, server);
        }

        [TestMethod]
        public void Constructor_validates_arguments()
        {
            var (client, server) = CreateSocketPair();
            var hostKey = new Dictionary<string, string>();

            Assert.ThrowsExactly<ArgumentNullException>(() => new Session(null!, hostKey, "SSH-2.0-X"));
            Assert.ThrowsExactly<ArgumentNullException>(() => new Session(server, null!, "SSH-2.0-X"));

            client.Dispose();
            server.Dispose();
        }

        [TestMethod]
        public void RemoteEndPoint_is_the_client_and_outlives_the_socket()
        {
            var (client, server) = CreateSocketPair();
            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");

            Assert.AreEqual(client.LocalEndPoint, session.RemoteEndPoint);
            session.Disconnect();
            Assert.AreEqual(client.LocalEndPoint, session.RemoteEndPoint);

            client.Dispose();
            server.Dispose();
        }

        [TestMethod]
        public async Task StartAsync_on_a_disconnected_socket_returns_immediately()
        {
            var (client, server) = CreateSocketPair();
            client.Dispose(); // "not connected" from the session's perspective

            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
            await session.StartAsync(); // must complete without error
            session.Disconnect();
            server.Dispose();
        }

        [TestMethod]
        public async Task StartAsync_after_Disconnect_returns_immediately()
        {
            // A host that refuses a client in SshServer.ConnectionAccepted
            // disconnects the session before the server starts it.
            var (client, server) = CreateSocketPair();
            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");

            await session.DisconnectAsync();
            await session.StartAsync(); // must complete without error

            client.Dispose();
        }

        [TestMethod]
        public async Task StartAsync_returns_when_session_is_already_marked_disconnected()
        {
            var (client, server) = CreateSocketPair();
            using (client)
            using (server)
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                typeof(Session)
                    .GetField("_disconnected", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .SetValue(session, true);

                await session.StartAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
        }

        [TestMethod]
        public void Limits_are_validated_and_share_one_outbound_budget()
        {
            var (client, server) = CreateSocketPair();

            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new Session(
                server, new Dictionary<string, string>(), "SSH-2.0-X",
                limits: new SessionLimits { MaximumOutboundBytes = 0 }));

            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X",
                limits: new SessionLimits { MaximumOutboundBytes = 100 });

            Assert.AreEqual(100L, session.Limits.MaximumOutboundBytes);
            Assert.IsTrue(session.TryReserveOutboundBuffer(60));
            Assert.AreEqual(60L, session.BufferedOutboundBytes);
            Assert.IsFalse(session.TryReserveOutboundBuffer(60));
            Assert.AreEqual(60L, session.BufferedOutboundBytes);

            session.ReleaseOutboundBuffer(60);
            Assert.AreEqual(0L, session.BufferedOutboundBytes);

            session.Disconnect();
            client.Dispose();
            server.Dispose();
        }

        [TestMethod]
        public void Disconnect_fires_once_and_is_idempotent()
        {
            var (client, server) = CreateSocketPair();
            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
            var count = 0;
            session.Disconnected += (_, _) => count++;

            session.Disconnect(DisconnectReason.ByApplication, "bye");
            session.Disconnect(DisconnectReason.ProtocolError, "again");
            session.DisconnectAsync().Wait(TimeSpan.FromSeconds(5));

            Assert.AreEqual(1, count);
            client.Dispose();
            server.Dispose();
        }

        [TestMethod]
        public void Keepalive_and_extension_helpers_are_safe_before_start()
        {
            var (client, server) = CreateSocketPair();
            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");

            session.ConfigureKeepalive(TimeSpan.FromSeconds(30));
            session.RegisterExtension("unit-test", "1");
            session.SendGlobalKeepalive();
            session.SendGlobalKeepalive();

            session.Disconnect();
            client.Dispose();
        }

        [TestMethod]
        public void Client_identification_accepts_software_versions_and_optional_comments()
        {
            Assert.IsTrue(Session.IsSupportedClientVersion("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"));
            Assert.IsTrue(Session.IsSupportedClientVersion("SSH-2.0-OpenSSH_for_Windows_9.5p1, LibreSSL 3.1.4"));
            Assert.IsTrue(Session.IsSupportedClientVersion("SSH-2.0-FxSsh"));
            Assert.IsTrue(Session.IsSupportedClientVersion("SSH-2.0-FxSsh comment with  multiple spaces"));

            // The software version and the separator are mandatory.
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0-"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0- comment"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-1.99-FxSsh"));
            Assert.IsFalse(Session.IsSupportedClientVersion("banner SSH-2.0-FxSsh"));

            // Embedded whitespace/control characters and non-ASCII bytes are
            // never valid: software must be printable ASCII minus space,
            // comments printable ASCII plus space.
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0-Fx\tSsh"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0-FxSsh bad\tcomment"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0-FxSsh bad\x01comment"));
            Assert.IsFalse(Session.IsSupportedClientVersion("SSH-2.0-FxSsh \u00e9"));
            Assert.IsFalse(Session.IsSupportedClientVersion(null!));
        }

        [TestMethod]
        public async Task StartAsync_accepts_a_banner_with_a_distribution_comment()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                const string banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20";
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-Unit");
                var disconnected = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                _ = session.StartAsync();
                await client.SendAsync(Encoding.ASCII.GetBytes(banner + "\r\n"), SocketFlags.None);
                await Task.Delay(500);

                Assert.IsFalse(disconnected.Task.IsCompleted,
                    "a valid distribution comment must not reject the client banner");
                Assert.AreEqual(banner, session.ClientVersion);

                session.Disconnect();
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public void ServerVersion_is_exposed()
        {
            var (client, server) = CreateSocketPair();
            var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-Unit");

            Assert.AreEqual("SSH-2.0-Unit", session.ServerVersion);

            session.Disconnect();
            client.Dispose();
        }

        [TestMethod]
        public async Task Keepalive_timeout_disconnects_an_unresponsive_client()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-Unit");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                // Probes fire every 150 ms; a raw client that only completes
                // the version exchange never answers them, so after three
                // missed probes the session must tear itself down.
                session.ConfigureKeepalive(TimeSpan.FromMilliseconds(150));
                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-Unit\r\n"u8.ToArray(), SocketFlags.None);

                await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public async Task Keepalive_probe_replies_reset_the_disconnect_counter()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                session.ConfigureKeepalive(TimeSpan.FromMilliseconds(150));
                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-X\r\n"u8.ToArray(), SocketFlags.None);

                // A pre-NEWKEYS packet is plaintext: frame a valid
                // SSH_MSG_REQUEST_FAILURE (type 82) reply exactly like a real
                // peer would. Each reply proves liveness and resets the
                // missed-probe counter, so the session never disconnects.
                var probeReply = new byte[]
                {
                    0x00, 0x00, 0x00, 0x0C, // packet length = 12
                    0x0A,                   // padding length = 10
                    0x52,                   // SSH_MSG_REQUEST_FAILURE
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                };

                for (var i = 0; i < 12; i++)
                {
                    await Task.Delay(100);
                    await client.SendAsync(probeReply, SocketFlags.None);
                    Assert.IsFalse(disconnected.Task.IsCompleted, $"disconnect after {(i + 1) * 100} ms");
                }
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public async Task Keepalive_counter_is_reset_by_any_inbound_packet()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                session.ConfigureKeepalive(TimeSpan.FromMilliseconds(400));
                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-X\r\n"u8.ToArray(), SocketFlags.None);

                // The peer never answers a probe but sends a packet every
                // 550 ms (~1.4 probe intervals), leaving ample jitter headroom
                // so three consecutive probes are never missed.
                var ignore = new byte[]
                {
                    0x00, 0x00, 0x00, 0x0C, // packet length = 12
                    0x06,                   // padding length = 6
                    0x02,                   // SSH_MSG_IGNORE
                    0x00, 0x00, 0x00, 0x00, // empty data string
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                };

                for (var i = 0; i < 8; i++)
                {
                    await Task.Delay(550);
                    Assert.IsFalse(disconnected.Task.IsCompleted, $"disconnected a live peer after {(i + 1) * 550} ms");
                    await client.SendAsync(ignore, SocketFlags.None);
                }
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public async Task Inactivity_timeout_disconnects_an_idle_session()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-Unit");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                session.ConfigureInactivityTimeout(TimeSpan.FromMilliseconds(300));
                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-Unit\r\n"u8.ToArray(), SocketFlags.None);

                // The banner and KEXINIT the server sends refresh the shared
                // idle clock once; after that, silence in both directions
                // must trip the hard cap within a timeout window or two.
                await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public async Task Inactivity_timeout_fires_without_any_client_traffic()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-Unit");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                // Unlike keepalive, the timeout needs no cooperation from the
                // client: a peer that never speaks at all is still reaped.
                session.ConfigureInactivityTimeout(TimeSpan.FromMilliseconds(300));
                _ = session.StartAsync();

                await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        [TestMethod]
        public async Task Ongoing_traffic_defers_the_inactivity_disconnect()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                session.ConfigureInactivityTimeout(TimeSpan.FromMilliseconds(600));
                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-X\r\n"u8.ToArray(), SocketFlags.None);

                // Same framing trick as the keepalive reply test: each
                // plaintext SSH_MSG_REQUEST_FAILURE is inbound traffic and
                // defers the timeout, so the session must stay alive.
                var probeReply = new byte[]
                {
                    0x00, 0x00, 0x00, 0x0C, // packet length = 12
                    0x0A,                   // padding length = 10
                    0x52,                   // SSH_MSG_REQUEST_FAILURE
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                };

                for (var i = 0; i < 12; i++)
                {
                    await Task.Delay(200);
                    await client.SendAsync(probeReply, SocketFlags.None);
                    Assert.IsFalse(disconnected.Task.IsCompleted, $"disconnect after {(i + 1) * 200} ms of ongoing traffic");
                }

                // Traffic stops: the hard cap must now fire.
                await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }

        /// <summary>RFC 4253 section 11.3: every implementation must understand DEBUG, though it may ignore it.</summary>
        [TestMethod]
        public async Task Debug_message_is_not_answered_as_unimplemented()
        {
            var (client, server) = CreateSocketPair();
            using (client)
            using (server)
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                using var peer = await PlaintextPeer.StartAsync(session, client);
                await peer.SendVersionAsync();

                await peer.SendPayloadAsync([4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                await peer.SendPayloadAsync([200]); // unknown type, sequence number 1

                byte[] payload;
                do
                    payload = await peer.ReadPayloadAsync();
                while (payload[0] == 20); // the server's KEXINIT

                CollectionAssert.AreEqual(new byte[] { 3, 0, 0, 0, 1 }, payload);
            }
        }

        [TestMethod]
        public async Task Timeouts_configured_after_a_disconnect_start_no_timer()
        {
            var (client, server) = CreateSocketPair();
            using (client)
            using (server)
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                await session.DisconnectAsync();

                session.ConfigureKeepalive(TimeSpan.FromMinutes(1));
                session.ConfigureInactivityTimeout(TimeSpan.FromMinutes(1));

                // Nothing disposes a timer created now; it would keep the
                // session in memory for the life of the process.
                Assert.IsNull(typeof(Session)
                    .GetField("_lifecycleTimer", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .GetValue(session));
            }
        }

        [TestMethod]
        public async Task Without_an_inactivity_timeout_an_idle_session_stays_connected()
        {
            var (client, server) = CreateSocketPair();
            try
            {
                var session = new Session(server, new Dictionary<string, string>(), "SSH-2.0-X");
                var disconnected = new TaskCompletionSource<bool>();
                session.Disconnected += (_, _) => disconnected.TrySetResult(true);

                _ = session.StartAsync();
                await client.SendAsync("SSH-2.0-X\r\n"u8.ToArray(), SocketFlags.None);
                await Task.Delay(1000);

                Assert.IsFalse(disconnected.Task.IsCompleted, "session was disconnected although no timeout is configured");
            }
            finally
            {
                client.Dispose();
                server.Dispose();
            }
        }
    }
}
