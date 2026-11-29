using System;
using System.Collections.Concurrent;
using System.Threading;
using FxSsh.Logging;

namespace FxSsh.IntegrationTests.Infrastructure
{
    /// <summary>
    /// Non-blocking console sink for the integration fixture.
    ///
    /// The library writes log entries synchronously on the thread that emits
    /// them, which includes the session's protocol pumps. A console whose
    /// reader is slow or stalled - most notably the Visual Studio test
    /// platform, which captures the test host's standard output and forwards
    /// it through its own pipeline - would then park a protocol pump and stall
    /// every session behind it, and the client that is waiting on that session
    /// hangs until its timeout.
    ///
    /// This sink decouples the two: entries are queued and a dedicated writer
    /// thread drains them in order, so the protocol pump only ever pays for a
    /// non-blocking enqueue. When the consumer falls too far behind, entries
    /// are dropped instead of blocking (the count is exposed as
    /// <see cref="Dropped"/>) - losing a trace line is always preferable to
    /// stalling the session under test.
    /// </summary>
    internal sealed class AsyncConsoleLogSink : ILogSink
    {
        private const int QueueCapacity = 4096;

        private static readonly Lazy<AsyncConsoleLogSink> LazyInstance = new(() => new AsyncConsoleLogSink());

        private readonly BlockingCollection<Entry> _queue = new(boundedCapacity: QueueCapacity);
        private readonly ConsoleLogSink _inner = new();
        private readonly Thread _writer;
        private long _dropped;

        private AsyncConsoleLogSink()
        {
            _writer = new Thread(Drain)
            {
                IsBackground = true,
                Name = "fxssh-log-writer",
            };
            _writer.Start();
        }

        /// <summary>
        /// The fixture's process-wide sink. Logging is configured once per
        /// process, so a single instance (and a single writer thread) serves
        /// every server a test starts.
        /// </summary>
        public static AsyncConsoleLogSink Instance => LazyInstance.Value;

        /// <summary>Entries discarded because the consumer could not keep up.</summary>
        public long Dropped => Interlocked.Read(ref _dropped);

        public void Write(LogLevel level, string message, Exception? exception = null)
        {
            if (!_queue.TryAdd(new Entry(level, message, exception)))
                Interlocked.Increment(ref _dropped);
        }

        private void Drain()
        {
            foreach (var entry in _queue.GetConsumingEnumerable())
            {
                try
                {
                    _inner.Write(entry.Level, entry.Message, entry.Exception);
                }
                catch
                {
                    // A broken console must never take the writer thread down.
                }
            }
        }

        private readonly record struct Entry(LogLevel Level, string Message, Exception? Exception);
    }
}
