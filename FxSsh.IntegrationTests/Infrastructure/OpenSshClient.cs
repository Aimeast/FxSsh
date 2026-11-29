using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FxSsh.IntegrationTests.Infrastructure
{
    /// <summary>
    /// Locates and drives the platform OpenSSH client (ssh, ssh-keygen, sftp,
    /// scp) for the real-client integration tests. Everything runs against
    /// 127.0.0.1 with a throw-away known_hosts file and explicit options, so
    /// nothing touches the developer's real SSH configuration.
    /// </summary>
    internal static class OpenSshClient
    {
        private static readonly Lazy<string> KnownHostsFile = new(() =>
        {
            var path = Path.Combine(Path.GetTempPath(), "fxssh-it-knownhosts-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(path, string.Empty);
            return path;
        });

        public static bool IsAvailable() => FindTool("ssh") != null && FindTool("ssh-keygen") != null;

        public static string SshPath => FindTool("ssh") ?? throw new InvalidOperationException("ssh not found");
        public static string SshKeygenPath => FindTool("ssh-keygen") ?? throw new InvalidOperationException("ssh-keygen not found");

        public static string? FindTool(string name)
        {
            var exeName = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? name + ".exe" : name;

            // Explicit override wins: the CI Windows job installs the latest
            // Win32-OpenSSH into a temp dir (the system client may lag the
            // library's catalog, e.g. mlkem needs 9.9+); locally point it at
            // any newer build the same way.
            var overrideDir = Environment.GetEnvironmentVariable("FXSSH_OPENSSH_DIR");
            if (!string.IsNullOrWhiteSpace(overrideDir))
            {
                var candidate = Path.Combine(overrideDir, exeName);
                if (File.Exists(candidate))
                    return candidate;
            }

            // On Windows prefer the system OpenSSH (System32\OpenSSH) over
            // MSYS/Git-Bash builds: the MSYS scp aborts without any output
            // when a remote STAT returns NO_SUCH_FILE (new-file uploads).
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                var windir = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
                var candidate = Path.Combine(windir, "System32", "OpenSSH", exeName);
                if (File.Exists(candidate))
                    return candidate;
            }

            foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator))
            {
                if (string.IsNullOrWhiteSpace(dir))
                    continue;

                var candidate = Path.Combine(dir.Trim('"'), exeName);
                if (File.Exists(candidate))
                    return candidate;
            }

            return null;
        }

        /// <summary>
        /// Common ssh/scp/sftp options: never touch the user's known_hosts or
        /// agent, keep logs quiet, and pin IPv4 loopback. The port flag is
        /// lowercase <c>-p</c> for ssh but uppercase <c>-P</c> for scp and
        /// sftp.
        /// </summary>
        public static string CommonOptions(int port, string? identity = null, bool fileTransferTool = false)
        {
            var options = new StringBuilder();
            options.Append(fileTransferTool ? "-P " : "-p ").Append(port).Append(' ');
            options.Append("-4 ");
            options.Append("-o StrictHostKeyChecking=no ");
            options.Append("-o UserKnownHostsFile=\"").Append(KnownHostsFile.Value).Append("\" ");
            options.Append("-o LogLevel=DEBUG2 ");
            options.Append("-o IdentitiesOnly=yes ");
            options.Append("-o PreferredAuthentications=publickey,password ");

            if (identity != null)
                options.Append("-i \"").Append(identity).Append("\" ");

            return options.ToString();
        }

        public static string Target(string username) => $"{username}@127.0.0.1";

        /// <summary>Generate a fresh key pair of the requested type; returns the private key path.</summary>
        public static string GenerateKeyPair(string directory, string keyType = "ecdsa", int? bits = null)
        {
            var keyPath = Path.Combine(directory, "test_key_" + keyType);
            var size = bits.HasValue ? $" -b {bits.Value}" : string.Empty;
            var result = RunProcess(SshKeygenPath, $"-t {keyType}{size} -N \"\" -f \"{keyPath}\" -C fxssh-integration-test", timeoutMs: 30_000);
            if (result.ExitCode != 0)
                throw new InvalidOperationException($"ssh-keygen ({keyType}) failed: {result.StandardError}");

            return keyPath;
        }

        /// <summary>
        /// Create an askpass helper that prints the password, for automating
        /// password authentication (OpenSSH 8.4+ honours
        /// SSH_ASKPASS_REQUIRE=force without a TTY/X11).
        /// </summary>
        public static (string ScriptPath, Dictionary<string, string> Environment) CreatePasswordAuthHelper(string directory, string password)
        {
            var scriptPath = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
                ? Path.Combine(directory, "askpass.cmd")
                : Path.Combine(directory, "askpass.sh");

            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                File.WriteAllText(scriptPath, $"@echo {password}\r\n");
            }
            else
            {
                File.WriteAllText(scriptPath, $"#!/bin/sh\necho '{password.Replace("'", "'\\''")}'\n");
                File.SetUnixFileMode(scriptPath, UnixFileMode.UserExecute | UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var env = new Dictionary<string, string>
            {
                ["SSH_ASKPASS"] = scriptPath,
                ["SSH_ASKPASS_REQUIRE"] = "force",
                ["DISPLAY"] = ":0",
            };
            return (scriptPath, env);
        }

        public static RunResult Ssh(string arguments, IReadOnlyDictionary<string, string>? environment = null, string? stdin = null, int timeoutMs = 60_000, string? workingDirectory = null)
            => RunProcess(SshPath, arguments, environment, stdin, timeoutMs, workingDirectory);

        /// <summary>
        /// Async variant of <see cref="Ssh"/>. Use it whenever several clients
        /// run at the same time: each synchronous call parks a thread-pool
        /// thread for the whole session, and those parked threads are the ones
        /// that would otherwise drain the client's output pipes (see
        /// <see cref="RunProcessAsync"/>).
        /// </summary>
        public static Task<RunResult> SshAsync(string arguments, IReadOnlyDictionary<string, string>? environment = null, string? stdin = null, int timeoutMs = 60_000, string? workingDirectory = null)
            => RunProcessAsync(SshPath, arguments, environment, stdin, timeoutMs, workingDirectory);

        /// <summary>
        /// Run ssh with a raw byte stdin/stdout path. Text helpers decode as
        /// UTF-8, which corrupts binary channel streams; transport tests
        /// hash and compare the exact bytes instead.
        /// </summary>
        public static (int ExitCode, byte[] StandardOutput, string StandardError) SshBinary(
            string arguments,
            byte[]? stdin = null,
            int timeoutMs = 120_000)
        {
            var psi = new ProcessStartInfo
            {
                FileName = SshPath,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = stdin != null,
                CreateNoWindow = true,
            };

            using var process = Process.Start(psi) ?? throw new InvalidOperationException("failed to start ssh");
            using var output = new MemoryStream();

            var readOutput = process.StandardOutput.BaseStream.CopyToAsync(output);
            var readError = process.StandardError.ReadToEndAsync();
            var writeInput = stdin == null
                ? Task.CompletedTask
                : Task.Run(async () =>
                {
                    try
                    {
                        await process.StandardInput.BaseStream.WriteAsync(stdin).ConfigureAwait(false);
                        await process.StandardInput.BaseStream.FlushAsync().ConfigureAwait(false);
                    }
                    catch (IOException)
                    {
                        // ssh exited before consuming all input; the exit code
                        // and stderr below explain why.
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                    finally
                    {
                        try { process.StandardInput.Close(); } catch { }
                    }
                });

            if (!process.WaitForExit(timeoutMs))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                throw new TimeoutException($"ssh {arguments} did not finish within {timeoutMs} ms");
            }

            writeInput.GetAwaiter().GetResult();
            readOutput.GetAwaiter().GetResult();
            var error = readError.GetAwaiter().GetResult();
            return (process.ExitCode, output.ToArray(), error);
        }

        /// <summary>Start a long-running ssh command (e.g. port forwarding) and return the process.</summary>
        public static Process StartSsh(string arguments, IReadOnlyDictionary<string, string>? environment = null)
        {
            var psi = new ProcessStartInfo
            {
                FileName = SshPath,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
            };

            if (environment != null)
            {
                foreach (var (key, value) in environment)
                    psi.EnvironmentVariables[key] = value;
            }

            return Process.Start(psi) ?? throw new InvalidOperationException("failed to start ssh");
        }

        public static RunResult RunProcess(string fileName, string arguments, IReadOnlyDictionary<string, string>? environment = null, string? stdin = null, int timeoutMs = 60_000, string? workingDirectory = null)
            => RunProcessAsync(fileName, arguments, environment, stdin, timeoutMs, workingDirectory).GetAwaiter().GetResult();

        /// <summary>
        /// Runs one process to completion, draining both output pipes from the
        /// moment it starts, on dedicated threads.
        ///
        /// Draining is not optional and not something to leave to the thread
        /// pool. The Win32 OpenSSH client parks inside its channel teardown
        /// (<c>chan_shutdown_read</c> -&gt; <c>fileio_close</c>) until its pending
        /// pipe writes complete, which never happens while the other end of the
        /// pipe is not actually being read; the client then sits there long
        /// after the command's output arrived, until it is killed. A pool-based
        /// reader that is queued rather than running is enough to trigger that,
        /// which is why the drains here own a thread each.
        ///
        /// Standard input is redirected and closed for the same reason: the
        /// client must not inherit the test host's standard input (under a test
        /// runner that handle is the runner's own IPC channel), and an
        /// immediate EOF is what a non-interactive <c>ssh command</c> expects.
        ///
        /// On timeout the process tree is killed and the client's last output
        /// plus its exit/stream state is attached to the exception, which is
        /// what identifies the step that stopped making progress.
        /// </summary>
        public static async Task<RunResult> RunProcessAsync(string fileName, string arguments, IReadOnlyDictionary<string, string>? environment = null, string? stdin = null, int timeoutMs = 60_000, string? workingDirectory = null)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
            };

            if (workingDirectory != null)
                psi.WorkingDirectory = workingDirectory;

            if (environment != null)
            {
                foreach (var (key, value) in environment)
                    psi.EnvironmentVariables[key] = value;
            }

            using var process = Process.Start(psi) ?? throw new InvalidOperationException($"failed to start {fileName}");

            // Start both drains before anything can block: each one owns a
            // thread, so it keeps reading even when the pool is busy - a reader
            // that is merely scheduled is as good as no reader to the client.
            var stdout = ReadToEndOnDedicatedThread(process.StandardOutput);
            var stderr = ReadToEndOnDedicatedThread(process.StandardError);

            try
            {
                if (stdin != null)
                    await process.StandardInput.WriteAsync(stdin).ConfigureAwait(false);
            }
            catch (IOException)
            {
                // The process exited before consuming all input; the exit code
                // and stderr explain why.
            }
            catch (ObjectDisposedException)
            {
            }
            finally
            {
                // EOF for the child; never inherit the parent's stdin instead.
                try { process.StandardInput.Close(); } catch { }
            }

            using var timeout = new CancellationTokenSource(timeoutMs);
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                var exited = false;
                try { exited = process.HasExited; } catch { }

                try { process.Kill(entireProcessTree: true); } catch { }

                var output = await CollectAsync(stdout).ConfigureAwait(false);
                var error = await CollectAsync(stderr).ConfigureAwait(false);
                throw new TimeoutException(
                    $"{Path.GetFileName(fileName)} {arguments} did not finish within {timeoutMs} ms" +
                    $" (exited={exited}, stdoutDrained={stdout.IsCompleted}," +
                    $" stderrDrained={stderr.IsCompleted})." +
                    $"{Environment.NewLine}stdout: {Summarize(output)}" +
                    $"{Environment.NewLine}stderr: {Summarize(error)}");
            }

            return new RunResult(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
        }

        /// <summary>
        /// Drain one output pipe on a thread of its own instead of the thread
        /// pool: the Win32 OpenSSH client waits for its pending pipe writes at
        /// exit, so a reader that is queued rather than running stalls it.
        /// </summary>
        private static Task<string> ReadToEndOnDedicatedThread(StreamReader reader)
            => Task.Factory.StartNew(
                reader.ReadToEnd,
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);

        /// <summary>
        /// Wait for an output drain after the process was killed. The pipes are
        /// at EOF by then, but a bounded wait keeps a stuck reader from turning
        /// a reported timeout into a second hang.
        /// </summary>
        private static async Task<string> CollectAsync(Task<string> drain)
        {
            try
            {
                return await drain.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
            catch
            {
                return string.Empty;
            }
        }

        /// <summary>Keep a failure message readable: report the tail of the output.</summary>
        private static string Summarize(string text)
        {
            const int limit = 2_000;
            var trimmed = text.Trim();
            if (trimmed.Length == 0)
                return "(empty)";
            return trimmed.Length <= limit ? trimmed : "..." + trimmed[^limit..];
        }

        public readonly record struct RunResult(int ExitCode, string StandardOutput, string StandardError);
    }
}
