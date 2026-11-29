using System;
using System.Buffers;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class IdleTimeoutCopyTests
    {
        [Fact]
        public async Task ATimedOutCopyWaitsForTheAbandonedRead()
        {
            SlowCancelableStream source = new SlowCancelableStream();
            using (MemoryStream destination = new MemoryStream())
            {
                await Assert.ThrowsAsync<TimeoutException>(() => source.CopyToAsync(destination, TimeSpan.FromMilliseconds(50)));
                Assert.True(source.ReadCompleted.Wait(TimeSpan.FromSeconds(2)));
            }
        }

        sealed class SlowCancelableStream : Stream
        {
            public ManualResetEventSlim ReadCompleted { get; } = new ManualResetEventSlim(false);

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
                    return 0;
                }
                catch (OperationCanceledException)
                {
                    ReadCompleted.Set();
                    throw;
                }
            }

            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
