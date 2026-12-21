using System;
using System.Collections.Generic;
using System.Threading;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace FxSsh.Tests.Wire
{
    [TestClass]
    public sealed class SshArrayPoolTests
    {
        // Fresh pool per test so TLS/shared stack state can't leak between tests.
        private static SshArrayPool CreatePool() => new();

        [TestMethod]
        public void Rent_negative_length_throws()
        {
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => CreatePool().Rent(-1));
        }

        [TestMethod]
        public void Rent_returns_power_of_two_bucket_at_least_requested()
        {
            var pool = CreatePool();

            Assert.AreEqual(16, pool.Rent(1).Length);
            Assert.AreEqual(16, pool.Rent(16).Length);
            Assert.AreEqual(32, pool.Rent(17).Length);
            Assert.AreEqual(64 * 1024, pool.Rent(64 * 1024).Length);
            Assert.AreEqual(128 * 1024, pool.Rent(128 * 1024).Length);
        }

        [TestMethod]
        public void Rent_beyond_max_bucket_allocates_exact_size()
        {
            var pool = CreatePool();

            var buffer = pool.Rent(128 * 1024 + 1);

            Assert.AreEqual(128 * 1024 + 1, buffer.Length);
        }

        [TestMethod]
        public void Return_then_Rent_reuses_the_same_buffer()
        {
            var pool = CreatePool();
            var first = pool.Rent(128);
            first[0] = 0xAB;

            pool.Return(first);
            var second = pool.Rent(128);

            Assert.AreSame(first, second);
        }

        [TestMethod]
        public void Return_with_clearArray_zeroes_the_buffer()
        {
            var pool = CreatePool();
            var buffer = pool.Rent(128);
            buffer.AsSpan().Fill(0xAB);

            pool.Return(buffer, clearArray: true);
            var reused = pool.Rent(128);

            Assert.AreSame(buffer, reused);
            Assert.AreEqual(0, reused[0]);
            Assert.AreEqual(0, reused[^1]);
        }

        [TestMethod]
        public void Return_of_non_bucket_size_is_dropped_silently()
        {
            var pool = CreatePool();
            var legitimate = pool.Rent(16);

            // 17 bytes is not a bucket size (and not a power of two): the
            // pool must silently drop it instead of corrupting a bucket.
            pool.Return(new byte[17]);
            pool.Return(new byte[8]);
            pool.Return(new byte[256 * 1024]);

            var next = pool.Rent(16);
            Assert.AreNotSame(legitimate, next);
        }

        [TestMethod]
        public void Shared_bucket_holds_a_full_peer_window_of_data_packet_buffers()
        {
            // The send path frames 64 maximum-size data packets into 64 KiB
            // bucket buffers, i.e. one OpenSSH 2 MiB peer window is 4 MiB.
            // Verify the shared bucket capacity directly, bypassing the
            // per-thread cache so the test does not depend on cache constants.
            const int packets = 64;
            const int requestSize = 32768 + 64;
            var pool = CreatePool();
            var buffers = new byte[packets][];
            for (var i = 0; i < packets; i++)
                buffers[i] = pool.Rent(requestSize);

            for (var i = 0; i < packets; i++)
                Assert.IsTrue(pool.TryReturnToShared(buffers[i]), $"buffer {i} was rejected by the shared bucket");

            Assert.AreEqual(packets, pool.GetSharedBufferCount(requestSize));
        }

        [TestMethod]
        public void A_peer_window_of_data_packets_returned_on_another_thread_is_reused()
        {
            // The send path: the sender rents a wire buffer per packet, the
            // send pump returns it on another thread. 64 packets of 32 KiB
            // data fill OpenSSH's 2 MiB window.
            const int packets = 64;
            const int requestSize = 32768 + 64;
            var pool = CreatePool();
            var rented = new HashSet<byte[]>();
            for (var i = 0; i < packets; i++)
            {
                rented.Add(pool.Rent(requestSize));
            }

            var pump = new Thread(() =>
            {
                foreach (var buffer in rented)
                {
                    pool.Return(buffer);
                }
            });
            pump.Start();
            pump.Join();

            // The returning thread's cache may keep at most this many buffers;
            // the rest must be available through the shared bucket. Use a
            // fresh thread for the rent phase so the test thread's own cache
            // cannot influence the result.
            var maxCached = SshArrayPool.MaxThreadCacheCount(requestSize);
            Assert.IsTrue(
                pool.GetSharedBufferCount(requestSize) >= packets - maxCached,
                $"shared bucket only kept {pool.GetSharedBufferCount(requestSize)} of {packets} buffers");

            var reused = 0;
            var rent = new Thread(() =>
            {
                for (var i = 0; i < packets; i++)
                {
                    if (rented.Contains(pool.Rent(requestSize)))
                        reused++;
                }
            });
            rent.Start();
            rent.Join();

            Assert.IsTrue(
                reused >= packets - maxCached,
                $"only {reused} of {packets} buffers were reused (maxCached={maxCached})");
        }

        [TestMethod]
        public void PooledBuffer_clear_on_dispose_zeroes_used_range_before_returning()
        {
            var pool = SshBuffers.Packets;
            var buffer = pool.Rent(128);
            buffer.AsSpan().Fill(0xAB);

            var pooled = new Session.PooledBuffer(buffer, 64, clearOnDispose: true);
            pooled.Dispose();

            var reused = pool.Rent(128);
            Assert.AreSame(buffer, reused);
            for (var i = 0; i < 64; i++)
                Assert.AreEqual(0, reused[i], $"byte {i} was not cleared");
            Assert.AreEqual(0xAB, reused[64], "bytes outside the used range must not be cleared");
            pool.Return(reused);
        }

        [TestMethod]
        public void Return_of_null_throws()
        {
            Assert.ThrowsExactly<ArgumentNullException>(() => CreatePool().Return(null!));
        }
    }
}
