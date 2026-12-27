using System;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using FxSsh;
using FxSsh.Algorithms;
using FxSsh.Logging;
using FxSsh.Services;
using FxSsh.Services.Pty;
using FxSsh.Services.Sftp;

namespace SshServerLoader
{
    class Program
    {
        static int windowWidth, windowHeight;
        static byte[] ptyModes;

        static void Main(string[] args)
        {
            var rsa2048BitPem = @"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQClBPKsmiTxCoez
E4Wt4nvNDVjLtkGQPUS/SbhJCL8J7pKrvsKRyXKM9GjGdxA7GKZR7sjqCWCU12oD
+EJuf/mpcA0JsBY4gUU8bp95U5mEM+ZOr2aNXYXAXy/J6GQRyd1jgkD2pm1qsWZJ
ahvXNJGMgx1lqI9woKU+PRssMtv1YupAxsSlo+xcfvC57fkaKIwUeCr6CkUlpIJN
zP5lvatKcpmjiWLSRHUpypx2wgZPz4SnB2qE77UH/yu1DlcsQgbVa7nr+qMWfxP7
Cpa+eTJC19c1GP+XxFaeqXDtuGaRlfBX/iihEcBnQuvsZJLg5jN0WKqvnpDfHgh/
M4IopC2pAgMBAAECggEBAImt6ibV6NJvHa7sL9FXMEFxzE8SffsxEyWiBS5yLKnF
sfu3CbEG6RrvZGeJuTIFK+caGekh78HfRGWRgSOehJe4lDgsAS4dtL1p8oYQmPnz
L0khEKgLimdpQ37q9GrfCGZYq4jebFXjMts3u4i/JFyenC1QCHVIovWdmAk1Wc2N
5bY+qlQZ4dSBl15cqNg0w4bbEF+yT+fOMm/raZANTr/IDIt88LcKpyimvUSGlZEE
OWx4hXAPbF4h/tqeH4O+Xzmtq/1pWwdbwNqWwOXow320c97U4ofCuDXcy0TeOwiX
gcPnaG99jX4Cy+IwdcVnDsJpN4FC2/sm1kGeOTRpIl0CgYEAy8gPV5RESpOyQ00j
dr36JQoymLwXDS114tuMPF7dX5YX3S+yyhl0ADa11tVH15CzOaVSF1wfxDeb1TRs
XcJoZBsxlH24BMPETB1ADy43pslRrkex54hcM4jDe3OYBTsVmV5A2sdxFGEKAbPn
uWsk8jeZ9AsEV3M2vinzJmS5XVsCgYEAz04dSW0GXiTBESYmno9DJiyx3dT4T0eq
bwtpZPCShEjU4BChwFg9V5fAmzw1iCrdYD68mwcxQYurp3Vgqo6u1YogRpeNfljq
VpKnVDbd3a1CTYYyWw81f4HzflpmWLgq1BGKkdwD83xZaFh7Y46cm+xEtrJpiVFM
GTagAokFvEsCgYB1EouV4g1V1wJ73c45Aq26J+CnlK+dl3d5jG5FpK6DosQ1A5kw
uGzHTqcrND7g3jXJMWw3FWr+nH//fe2f8/drQ6A5UfytaBbXL5rE3eWFAXXWrUPM
468swC6mNuOoZahkAx05U4lojtNj5QqEoMSKD114MfgdkYhquckCTq2brwKBgQC5
s1zS0II6xSvZw9YmhWj+gl0WvVduFWGcNZnE3SgyrddbnCp5VdIlbAASTx4ZC2Th
eXGUYh4CfC5ZRPFB96ywBxqggdQzEU1iHd8ctkWK9VCGh6cGIRqoTO2lCy/RW7Cp
5ci+nls/uu2QZmqppS+vETgAfNPDOXs0vtUZUEs9/wKBgDNQonVvTTQIRbaRbxXu
eVqxAVYBb8PSPBjfigb4/sGzu4iYaxuCHOkA8AK9B9SmGjaQHJ4h9t+kJKe9xNie
v7sG5pguzUyd+AJIafbeh2Iryva/Nw3Shb7Jl6EX/lX3o/B9hRziWKV0IvwCUF/1
iyxhUEyZT7ugi8eNl5zVJgmN
-----END PRIVATE KEY-----";
            var ecdsap256Pem = @"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPHkoVMg7fVw+20dJ
iZrIo86ikidAv9V/ImB7q8QJ3f6hRANCAAShaGB2y+jNBGKsI+r4l+Bq82q+UVUn
lPBvdBz9mGA32F9oosJ1s6mPmsasSI5FdG0B8sbQMLD7j5/8Lcjb1P4I
-----END PRIVATE KEY-----";
            var ecdsap384Pem = @"-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBgquj404eo5PGToagO
tXFnhf8/kryAfQFlNEqrruGrGrAmQWuHjDeG2yxnMYpgYrShZANiAASvXyCM6j2f
n5ytuT/ekSiWcd1KoGexHWxXE7AVWfdXY0o2iJpZxRIZbqhiLfIruAxYFlvNnaGh
UNEj76uLE5jR1xdH471mzsEPWrxi/CeTm0OyQ6yQg3pQH5FFVyCR1so=
-----END PRIVATE KEY-----";
            var ecdsap521Pem = @"-----BEGIN PRIVATE KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAGXO87cgkpAPLIWoc
kZirXguaO7WeAFtO+z5TtfHyTLEgSUWlGhP1PZ3ZbyLf0ht6t4X46TQQn7Eyqkuy
XgXZ0RihgYkDgYYABAAa9hQJavg/gAqUEIVoL1TucLMu1gCElMvX68BrJQoYdoNe
gbR4mS/oiOdvU5zm4H2ABo6gDYo2Pl4W80lqL3nGdgAwdNN7udRi/A5wc39KvZ5w
bbDmx/ly7kvagszIWafjG8Hzg5v5kKBbdYw9A+9pN2cbhWXug41xR1rLDOI6hFSn
TA==
-----END PRIVATE KEY-----";

            Log.Configure(new LogOptions
            {
                MinLevel = LogLevel.Info,
                Sink = new ConsoleLogSink(),
            });

            var server = new SshServer();
            server.AddHostKey("rsa-sha2-256", rsa2048BitPem);
            server.AddHostKey("rsa-sha2-512", rsa2048BitPem);
            server.AddHostKey("ecdsa-sha2-nistp256", ecdsap256Pem);
            server.AddHostKey("ecdsa-sha2-nistp384", ecdsap384Pem);
            server.AddHostKey("ecdsa-sha2-nistp521", ecdsap521Pem);

            server.Algorithms.ConfigureHazmat(catalog =>
            {
                // 1. Old name: an alias reuses the built-in factory - no new
                //    cryptographic code. curve25519-sha256@libssh.org is the
                //    legacy OpenSSH name for the built-in curve25519-sha256.
                catalog.KeyExchangeCollection.AddAlias("curve25519-sha256@libssh.org", "curve25519-sha256");

                // 2. Client implementation is buggy - remove the algorithm so
                //    those clients fail over to the remaining ones.
                catalog.HostKeyCollection.Remove("ecdsa-sha2-nistp521");

                // 3. Old algorithm, enabled on demand. The core ships the
                //    legacy ciphers (3des-cbc, aes192/128-cbc, aes192/128-ctr)
                //    with real factories, seeded as Disable at the tail of the
                //    category so they stay out of negotiation; Enable flips it
                //    to Obsolete at that (least-preferred) position and the
                //    startup log warns about it.
                catalog.EncryptionCollection.Enable("aes256-cbc");

                // 4. Replace an entry in place. Add() swaps the factory of
                //    the same-named entry (keeping its position) and tags it
                //    Custom, which also re-enables a Disable-seeded one.
                //    This turns the legacy aes128-ctr fallback back on for
                //    old OpenSSH clients at its configured position; the
                //    startup log warns about it.
                catalog.EncryptionCollection.Add("aes128-ctr", _ => new CipherInfo(Aes.Create(), 128, CipherModeEx.CTR));
            });

            server.ConnectionAccepted += server_ConnectionAccepted;

            server.Start();

            Task.Delay(-1).Wait();
        }

        static void server_ConnectionAccepted(object sender, Session e)
        {
            Log.Info("Connection accepted.");

            e.ServiceRegistered += e_ServiceRegistered;
            e.KeysExchanged += e_KeysExchanged;
        }

        private static void e_KeysExchanged(object sender, KeyExchangeArgs e)
        {
            foreach (var keyExchangeAlg in e.KeyExchangeAlgorithms)
            {
                Log.Debug($"Key exchange algorithm: {keyExchangeAlg}.");
            }
        }

        static void e_ServiceRegistered(object sender, SshService e)
        {
            var session = (Session)sender;
            Log.Info($"Session {BitConverter.ToString(session.SessionId).Replace("-", "")} requesting {e.GetType().Name}.");

            if (e is UserAuthService)
            {
                var service = (UserAuthService)e;
                // WARNING: Enabling "none" auth poses a high security risk. Please ensure you understand the risks before using it.
                service.EnableNoneAuth = true;
                service.UserAuth += service_UserAuth;
            }
            else if (e is ConnectionService)
            {
                var service = (ConnectionService)e;
                service.CommandOpened += service_CommandOpened;
                service.SubsystemRequested += service_SubsystemRequested;
                service.EnvReceived += service_EnvReceived;
                service.PtyReceived += service_PtyReceived;
                service.TcpForwardRequest += service_TcpForwardRequest;
                service.TcpForwardRequestReceived += service_TcpForwardRequestReceived;
            }
        }

        static void service_TcpForwardRequestReceived(object sender, TcpForwardRequestArgs e)
        {
            Log.Info($"Peer requests reverse forward at {e.Address}:{e.Port}.");

            var allow = true;  // func(e.Address, e.Port, e.AttachedUserAuthArgs);
            e.Accepted = allow;
        }

        static async Task TrySendChannelDataAsync(Channel channel, byte[] data)
        {
            try
            {
                await channel.SendDataAsync(data);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (InvalidOperationException ex)
            {
                // Backpressure: the send-backlog cap tripped. Stop feeding
                // this channel instead of retrying into a full backlog.
                Log.Warn($"Channel {channel.ServerChannelId} backpressure: {ex.Message}");
            }
            catch (Exception)
            {
                // Channel/session torn down mid-send; nothing left to do.
            }
        }

        static async Task TryTerminalInputAsync(ITerminal terminal, ReadOnlyMemory<byte> data)
        {
            try
            {
                await terminal.OnInputAsync(data);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (Exception)
            {
                // Terminal disposed during teardown; nothing left to do.
            }
        }

        static void service_TcpForwardRequest(object sender, TcpRequestArgs e)
        {
            Log.Info($"Received a request to forward data to {e.Host}:{e.Port}.");

            var allow = true;  // func(e.Host, e.Port, e.AttachedUserAuthArgs);

            if (!allow)
            {
                e.Channel.SendClose();
                return;
            }

            var tcp = new TcpForwardService(e.Host, e.Port, e.OriginatorIP, e.OriginatorPort);
            e.Channel.DataReceived += (ss, ee) => tcp.OnData(ee);
            e.Channel.EofReceived += (ss, ee) => tcp.OnClose();
            e.Channel.CloseReceived += (ss, ee) => tcp.OnClose();
            e.Channel.ForceClosed += (ss, ee) => tcp.OnClose();
            tcp.DataReceived += async (ss, ee) => await TrySendChannelDataAsync(e.Channel, ee);
            tcp.EofReceived += async (ss, ee) =>
            {
                try { await e.Channel.SendEofAsync(); } catch { }
            };
            // Wait for every accepted byte to be framed before CLOSE, so the
            // close cannot overtake the target's final response.
            tcp.CloseReceived += async (ss, ee) =>
            {
                try { await e.Channel.SendCloseAsync(); } catch { }
            };
            tcp.Start();
        }

        static void service_PtyReceived(object sender, PtyArgs e)
        {
            Log.Info($"Request to create a PTY received for terminal type {e.Terminal}.");
            windowWidth = (int)e.WidthChars;
            windowHeight = (int)e.HeightRows;
            ptyModes = e.Modes;
        }

        static void service_EnvReceived(object sender, EnvironmentArgs e)
        {
            Log.Info($"Received environment variable {e.Name}:{e.Value}.");
        }

        static void service_UserAuth(object sender, UserAuthArgs e)
        {
            Log.Info($"Client {e.KeyAlgorithm} fingerprint: {e.Fingerprint}.");

            e.Result = true;
        }

        static void service_SubsystemRequested(object sender, SubsystemRequestedArgs e)
        {
            Log.Info($"Subsystem requested: {e.Name}.");

            if (e.Name != "sftp")
                return;

            e.Agreed = true;
            // Default SFTP root is the current user's home directory.
            // To serve read-only, use: new SftpService(readOnly: true);
            // The built-in path jail is best-effort: pair it with OS-level isolation
            // when local users can create links inside the root.
            var sftp = new SftpService();
            sftp.Attach(e.Channel);
        }

        static void service_CommandOpened(object sender, CommandRequestedArgs e)
        {
            Log.Info($"Channel {e.Channel.ServerChannelId} runs {e.ShellType}: \"{e.CommandText}\", client key SHA256:{e.AttachedUserAuthArgs.Fingerprint}.");

            e.Agreed = true;  // func(e.ShellType, e.CommandText, e.AttachedUserAuthArgs);

            if (!e.Agreed)
                return;

            if (e.ShellType == "shell")
            {
                // Windows: Win32 Pseudo Console (ConPTY, Windows 10 1809+).
                // Linux: devpts/ptmx via fork + exec (see FxSsh.Services.Pty).
                var shell = OperatingSystem.IsWindows() ? "cmd.exe" : "bash";
                var terminal = TerminalFactory.Create(shell, windowWidth, windowHeight, ptyModes);

                e.Channel.WindowChange += (ss, ee) => terminal.Resize((int)ee.WidthColumns, (int)ee.HeightRows);
                e.Channel.DataReceived += async (ss, ee) => await TryTerminalInputAsync(terminal, ee);
                e.Channel.CloseReceived += (ss, ee) => terminal.OnClose();
                e.Channel.ForceClosed += (ss, ee) => terminal.OnClose();
                // No EofReceived wiring: an interactive terminal has no
                // half-close API, and a client EOF must not kill the shell.
                terminal.DataReceived += async (ss, ee) => await TrySendChannelDataAsync(e.Channel, ee);
                // Queue the close behind every terminal write that is already
                // in flight; an immediate SendClose could truncate the shell's
                // last output.
                terminal.CloseReceived += async (ss, ee) =>
                {
                    try { await e.Channel.SendCloseAsync(ee); } catch { }
                };

                terminal.Run();
            }
            else if (e.ShellType == "exec")
            {
                var parser = new Regex(@"(?<cmd>git-receive-pack|git-upload-pack|git-upload-archive) \'/?(?<proj>.+)\.git\'");
                var match = parser.Match(e.CommandText);
                var command = match.Groups["cmd"].Value;
                var project = match.Groups["proj"].Value;

                var git = new GitService(command, project);

                e.Channel.DataReceived += (ss, ee) => git.OnData(ee);
                // A client half-close (SSH_MSG_CHANNEL_EOF) ends the request
                // stream: close the child's stdin so git can flush its
                // response and exit instead of waiting for input forever.
                e.Channel.EofReceived += (ss, ee) => git.OnClose();
                e.Channel.CloseReceived += (ss, ee) => git.OnClose();
                e.Channel.ForceClosed += (ss, ee) => git.OnClose();
                git.DataReceived += async (ss, ee) => await TrySendChannelDataAsync(e.Channel, ee);
                // Report the exit status only after the child's output is flushed.
                git.CloseReceived += async (ss, ee) =>
                {
                    try { await e.Channel.SendCloseAsync(ee); } catch { }
                };

                git.Start();
            }
            else if (e.ShellType == "subsystem")
            {
                // SFTP is handled through the dedicated SubsystemRequested
                // event (see service_SubsystemRequested); other subsystems
                // are rejected by leaving Agreed unset.
            }
        }
    }
}

