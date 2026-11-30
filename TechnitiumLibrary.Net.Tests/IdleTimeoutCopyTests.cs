using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class IdleTimeoutCopyTests
    {
        const int CopyBufferSize = 64 * 1024;

        [Fact]
        public async Task IdleTimeoutCopyTransfersBytesUntilTheSourceEnds()
        {
            using (MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3 }))
            using (MemoryStream destination = new MemoryStream())
            {
                await source.CopyToAsync(destination, TimeSpan.FromSeconds(2));
                Assert.Equal(new byte[] { 1, 2, 3 }, destination.ToArray());
            }
        }

        [Fact]
        public async Task ATimedOutCopyWaitsForTheAbandonedRead()
        {
            PendingWriteStream source = new PendingWriteStream();
            using (MemoryStream destination = new MemoryStream())
            {
                Task copy = source.CopyToAsync(destination, TimeSpan.FromMilliseconds(50));

                await WaitAsync(source.Started);
                await WaitAsync(source.Cancelled);
                await Task.Delay(200);

                Assert.False(copy.IsCompleted);
                AssertBufferStillRented(source.Buffer);

                source.Release();
                await Assert.ThrowsAsync<TimeoutException>(() => copy);
                Assert.True(source.WrotePoison);
                Assert.Equal(0, destination.Length);
            }
        }

        [Fact]
        public async Task ACancelledCopyWaitsForTheAbandonedRead()
        {
            PendingWriteStream source = new PendingWriteStream();
            using (MemoryStream destination = new MemoryStream())
            using (CancellationTokenSource cancellation = new CancellationTokenSource())
            {
                Task copy = source.CopyToAsync(destination, TimeSpan.FromSeconds(30), cancellation.Token);

                await WaitAsync(source.Started);
                cancellation.Cancel();
                await WaitAsync(source.Cancelled);
                await Task.Delay(200);

                Assert.False(copy.IsCompleted);
                AssertBufferStillRented(source.Buffer);

                source.Release();
                await Assert.ThrowsAsync<OperationCanceledException>(() => copy);
                Assert.True(source.WrotePoison);
                Assert.Equal(0, destination.Length);
            }
        }

        [Fact]
        public async Task ACooperativeReadTimesOutWithoutHanging()
        {
            using (CooperativeStream source = new CooperativeStream())
            using (MemoryStream destination = new MemoryStream())
            {
                Task copy = source.CopyToAsync(destination, TimeSpan.FromMilliseconds(50));
                Task finished = await Task.WhenAny(copy, Task.Delay(TimeSpan.FromSeconds(5)));
                Assert.Same(copy, finished);
                await Assert.ThrowsAsync<TimeoutException>(() => copy);
            }
        }

        static async Task WaitAsync(Task task)
        {
            Task finished = await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.Same(task, finished);
            await task;
        }

        static void AssertBufferStillRented(byte[] captured)
        {
            Assert.NotNull(captured);
            List<byte[]> rented = new List<byte[]>();
            try
            {
                for (int i = 0; i < 64; i++)
                {
                    byte[] candidate = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
                    Assert.False(ReferenceEquals(candidate, captured));
                    rented.Add(candidate);
                }
            }
            finally
            {
                foreach (byte[] candidate in rented)
                    ArrayPool<byte>.Shared.Return(candidate);
            }
        }

        sealed class PendingWriteStream : Stream
        {
            readonly TaskCompletionSource<bool> _started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            readonly TaskCompletionSource<bool> _cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            readonly TaskCompletionSource<bool> _release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            public Task Started
            { get { return _started.Task; } }

            public Task Cancelled
            { get { return _cancelled.Task; } }

            public byte[] Buffer { get; private set; }

            public bool WrotePoison { get; private set; }

            public void Release()
            {
                _release.TrySetResult(true);
            }

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                Buffer = buffer;
                _started.TrySetResult(true);

                using (cancellationToken.Register(() => _cancelled.TrySetResult(true)))
                    await _cancelled.Task.ConfigureAwait(false);

                await _release.Task.ConfigureAwait(false);
                buffer[offset] = 0xA5;
                WrotePoison = true;
                return 1;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            public override void Flush()
            { }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }

        sealed class CooperativeStream : Stream
        {
            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
                return 0;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            public override void Flush()
            { }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }
    }
}
