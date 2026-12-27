using System;
using System.Buffers;
using System.Text;

namespace FxSsh
{
    /// <summary>
    /// SSH wire-format writer. Backed by the library's dedicated SSH packet
    /// buffer pool instead of a <see cref="System.IO.MemoryStream"/>: every
    /// write goes directly into a pooled buffer via <c>Span&lt;byte&gt;</c>,
    /// with O(1) amortized growth (capacity doubles, rented from the pool).
    /// When the caller actually needs the bytes, <see cref="ToByteArray"/>
    /// allocates exactly one right-sized array and copies once - or, for
    /// callers that already own a destination buffer, <see cref="TryWriteTo"/>
    /// copies with zero intermediate allocation.
    ///
    /// The pooled buffer is returned to the pool by <see cref="Dispose"/>;
    /// this writer is IDisposable so callers that take a writer by value
    /// (the fluent `new SshDataWriter(...).Write(...).ToByteArray()` idiom)
    /// are rewired to either dispose via `using` or pay the one
    /// <see cref="ToByteArray"/> copy which also releases the rental. A
    /// finalizer guards against the rented buffer leaking if dispose is
    /// forgotten, but explicit disposal is strongly preferred.
    /// </summary>
    public sealed class SshDataWriter : IDisposable
    {
        private byte[] _buffer;
        private int _length;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="SshDataWriter"/> class
        /// backed by a buffer rented from the shared packet pool.
        /// </summary>
        /// <param name="expectedCapacity">
        /// The initial capacity to rent, in bytes; the pool may return a
        /// larger buffer. The buffer doubles in size when more space is
        /// needed.
        /// </param>
        public SshDataWriter(int expectedCapacity = 4096)
        {
            // Rent at least a reasonable chunk so the common small-message
            // path never grows. ArrayPool may hand back more than requested,
            // which is fine - we track Length, not capacity.
            _buffer = SshBuffers.Packets.Rent(Math.Max(1, expectedCapacity));
            _length = 0;
        }

        /// <summary>
        /// Gets the number of bytes written so far.
        /// </summary>
        public int Length => _length;

        /// <summary>
        /// Read-only view of the bytes written so far. Use to feed the
        /// accumulated payload into another writer/encoder without forcing
        /// a <see cref="ToByteArray"/> copy. The memory is backed by the
        /// pooled rental and is only valid until the writer is disposed or
        /// <see cref="ToByteArray"/>/<see cref="TryWriteTo"/> is called.
        /// </summary>
        public ReadOnlyMemory<byte> AsMemory()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));
            return _buffer.AsMemory(0, _length);
        }

        /// <summary>
        /// Writable view over the bytes already written, for backfilling
        /// header fields after the payload is known (e.g. the SSH
        /// packet_length and padding_length reserved at the start of a frame).
        /// </summary>
        internal Span<byte> GetSpan(int offset, int length)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));
            if ((uint)offset > (uint)_buffer.Length || (uint)length > (uint)(_buffer.Length - offset))
                throw new ArgumentOutOfRangeException(nameof(length));
            return _buffer.AsSpan(offset, length);
        }

        /// <summary>
        /// The pooled array backing this writer. Valid until the writer is
        /// disposed or detached; used by the framing hot path for in-place
        /// cipher transforms, which take <c>byte[]</c> rather than spans.
        /// </summary>
        internal byte[] GetBufferArray()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));
            return _buffer;
        }

        /// <summary>
        /// Transfer ownership of the pooled buffer to the caller without
        /// copying. The writer is marked disposed and will not return the
        /// buffer, so the caller must eventually return it to
        /// <see cref="SshBuffers.Packets"/> itself.
        /// </summary>
        internal byte[] DetachBuffer()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));

            var buffer = _buffer;
            _buffer = null!;
            _disposed = true;
            GC.SuppressFinalize(this);
            return buffer;
        }

        /// <summary>
        /// Compact the writer into a freshly allocated, exactly-sized array
        /// and release the pooled rental. The returned array is the caller's
        /// to keep; the writer is disposed after this call.
        /// </summary>
        public byte[] ToByteArray()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));

            var result = new byte[_length];
            if (_length > 0)
                Buffer.BlockCopy(_buffer, 0, result, 0, _length);

            // Rental goes back to the pool now that we've surfaced an
            // independent copy; further writes would re-rent.
            SshBuffers.Packets.Return(_buffer);
            _disposed = true;
            _buffer = null!;
            GC.SuppressFinalize(this);
            return result;
        }

        /// <summary>
        /// Copy the written bytes into <paramref name="destination"/> and
        /// release the pooled rental. Returns false (without writing) if the
        /// destination is too small; the writer is still disposed on success.
        /// Use this when the caller already owns the target buffer (e.g. the
        /// SSH packet frame) to avoid the intermediate array from
        /// <see cref="ToByteArray"/>.
        /// </summary>
        public bool TryWriteTo(Span<byte> destination)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));
            if (destination.Length < _length)
                return false;

            var written = _buffer.AsSpan(0, _length);
            written.CopyTo(destination);

            SshBuffers.Packets.Return(_buffer);
            _disposed = true;
            _buffer = null!;
            GC.SuppressFinalize(this);
            return true;
        }

        internal Span<byte> Reserve(int count)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshDataWriter));

            var required = _length + count;
            if (required > _buffer.Length)
            {
                // Double-and-rent: amortized O(1) growth, matches MemoryStream
                // semantics but with pooled buffers (no LOH-stuck buffers).
                var newSize = _buffer.Length;
                while (newSize < required)
                    newSize <<= 1;

                var next = SshBuffers.Packets.Rent(newSize);
                _buffer.AsSpan(0, _length).CopyTo(next);
                SshBuffers.Packets.Return(_buffer);
                _buffer = next;
            }

            var slot = _buffer.AsSpan(_length, count);
            _length += count;
            return slot;
        }

        /// <summary>
        /// Writes an SSH <c>boolean</c> (RFC 4251 section 5): a single byte
        /// with value 1 for true and 0 for false.
        /// </summary>
        /// <param name="value">The value to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter Write(bool value)
        {
            Reserve(1)[0] = value ? (byte)1 : (byte)0;
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>byte</c> (RFC 4251 section 5): a single 8-bit
        /// value.
        /// </summary>
        /// <param name="value">The value to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter Write(byte value)
        {
            Reserve(1)[0] = value;
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>uint32</c> (RFC 4251 section 5) in big-endian
        /// order, advancing the position by 4 bytes.
        /// </summary>
        /// <param name="value">The value to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter Write(uint value)
        {
            var s = Reserve(4);
            s[0] = (byte)(value >> 24);
            s[1] = (byte)(value >> 16);
            s[2] = (byte)(value >> 8);
            s[3] = (byte)(value & 0xFF);
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>uint64</c> (RFC 4251 section 5) in big-endian
        /// order, advancing the position by 8 bytes.
        /// </summary>
        /// <param name="value">The value to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter Write(ulong value)
        {
            var s = Reserve(8);
            s[0] = (byte)(value >> 56);
            s[1] = (byte)(value >> 48);
            s[2] = (byte)(value >> 40);
            s[3] = (byte)(value >> 32);
            s[4] = (byte)(value >> 24);
            s[5] = (byte)(value >> 16);
            s[6] = (byte)(value >> 8);
            s[7] = (byte)(value & 0xFF);
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>string</c> (RFC 4251 section 5): a <c>uint32</c>
        /// byte count followed by the bytes obtained by encoding
        /// <paramref name="str"/> with <paramref name="encoding"/>.
        /// </summary>
        /// <param name="str">The string to write.</param>
        /// <param name="encoding">The encoding used to produce the payload bytes.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter Write(string str, Encoding encoding)
        {
            ArgumentNullException.ThrowIfNull(str);
            ArgumentNullException.ThrowIfNull(encoding);

            // Encode straight into the reserved slot - no intermediate byte[].
            var byteCount = encoding.GetByteCount(str);
            Write((uint)byteCount);
            encoding.GetBytes(str, Reserve(byteCount));
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>name-list</c> (RFC 4251 section 5): a <c>uint32</c>
        /// byte count followed by the comma-separated ASCII names.
        /// </summary>
        /// <param name="names">The names to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter WriteNameList(string[] names)
        {
            ArgumentNullException.ThrowIfNull(names);

            // ASCII is one byte per char, so the encoded size is known up front
            // and the names go straight into the slot without a joined string.
            var byteCount = Math.Max(0, names.Length - 1);
            foreach (var name in names)
                byteCount += name.Length;

            Write((uint)byteCount);
            var slot = Reserve(byteCount);
            for (var i = 0; i < names.Length; i++)
            {
                if (i > 0)
                {
                    slot[0] = (byte)',';
                    slot = slot[1..];
                }
                slot = slot[Encoding.ASCII.GetBytes(names[i], slot)..];
            }
            return this;
        }

        /// <summary>
        /// Writes an SSH <c>mpint</c> (RFC 4251 section 5): a <c>uint32</c>
        /// byte count followed by <paramref name="data"/> interpreted as a
        /// big-endian unsigned integer. Leading zero bytes are dropped, zero
        /// is written as a zero-length value, and when the high bit of the
        /// first remaining byte is set (which would otherwise read as a
        /// negative number) a 0x00 byte is inserted to keep the value
        /// positive.
        /// </summary>
        /// <param name="data">The big-endian bytes of the integer value.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter WriteMpint(ReadOnlyMemory<byte> data)
        {
            // Fixed-width values such as ECDSA r and s can have unnecessary
            // leading zero bytes, and PuTTY-based clients reject the padded
            // form.
            var start = data.Span.IndexOfAnyExcept((byte)0);
            data = start < 0 ? ReadOnlyMemory<byte>.Empty : data[start..];

            if (data.Length == 0)
            {
                Write((uint)0);
            }
            else
            {
                var length = (uint)data.Length;
                var high = ((data.Span[0] & 0x80) != 0);
                if (high)
                {
                    Write(length + 1);
                    Write((byte)0);
                    WriteBytes(data);
                }
                else
                {
                    Write(length);
                    WriteBytes(data);
                }
            }
            return this;
        }

        /// <summary>
        /// Writes raw bytes with no length prefix.
        /// </summary>
        /// <param name="data">The bytes to copy into the payload.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter WriteBytes(ReadOnlyMemory<byte> data)
        {
            data.Span.CopyTo(Reserve(data.Length));
            return this;
        }

        /// <summary>
        /// Writes a length-prefixed binary blob: a <c>uint32</c> byte count
        /// followed by the bytes of <paramref name="data"/>.
        /// </summary>
        /// <param name="data">The payload bytes to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter WriteBinary(ReadOnlyMemory<byte> data) => WriteBinary(data.Span);

        /// <summary>
        /// Writes a length-prefixed binary blob: a <c>uint32</c> byte count
        /// followed by the bytes of <paramref name="data"/>. Also writes a
        /// constant SSH <c>string</c> from a UTF-8 literal (<c>"name"u8</c>)
        /// without any encoding step.
        /// </summary>
        /// <param name="data">The payload bytes to write.</param>
        /// <returns>This writer, to allow call chaining.</returns>
        public SshDataWriter WriteBinary(ReadOnlySpan<byte> data)
        {
            Write((uint)data.Length);
            data.CopyTo(Reserve(data.Length));
            return this;
        }

        /// <summary>
        /// Returns the pooled buffer to the shared pool. Using the writer
        /// afterwards throws <see cref="ObjectDisposedException"/>; calling
        /// this more than once is a no-op.
        /// </summary>
        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;
            if (_buffer != null)
            {
                SshBuffers.Packets.Return(_buffer);
                _buffer = null!;
            }
            GC.SuppressFinalize(this);
        }

        // Safety net: if a writer is dropped without Dispose/ToByteArray,
        // return the rented buffer to the pool rather than letting it leak.
        // The normal exit paths suppress finalization, so writers that are
        // used correctly never reach the finalizer queue.
        /// <summary>
        /// Finalizes an instance of the <see cref="SshDataWriter"/> class.
        /// Acts as a safety net for writers that are garbage-collected
        /// without having been disposed: the rented buffer is returned to
        /// the shared pool so it can be reused instead of leaking.
        /// </summary>
        ~SshDataWriter()
        {
            if (_buffer != null)
            {
                SshBuffers.Packets.Return(_buffer);
                _buffer = null!;
            }
        }
    }
}
