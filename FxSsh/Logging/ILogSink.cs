#nullable enable
using System;

namespace FxSsh.Logging
{
    /// <summary>
    /// Log output destination. Implementations are responsible for their own
    /// thread safety.
    ///
    /// <see cref="Write"/> is called synchronously on the thread that emits the
    /// entry, which includes the session's protocol pumps. A sink that blocks -
    /// because its destination is slow, full, or not being drained - therefore
    /// stalls the session it is logging for. Buffer asynchronously (queue on a
    /// writer thread, or drop) when the destination can block; only sinks of a
    /// known-fast destination may write inline.
    /// </summary>
    public interface ILogSink
    {
        /// <summary>
        /// Write a single log entry.
        /// </summary>
        /// <param name="level">Severity of the entry.</param>
        /// <param name="message">Pre-formatted message. Never null.</param>
        /// <param name="exception">Optional exception to attach (Debug/Info levels usually pass null).</param>
        void Write(LogLevel level, string message, Exception? exception = null);
    }
}
