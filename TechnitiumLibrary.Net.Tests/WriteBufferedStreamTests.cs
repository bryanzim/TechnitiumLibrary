using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class WriteBufferedStreamTests
    {
        [Fact]
        public void NegativeWriteCountThrows()
        {
            using (MemoryStream inner = new MemoryStream())
            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
            {
                Assert.Throws<ArgumentOutOfRangeException>(() => stream.Write(new byte[4], 0, -1));
                stream.Write(new byte[4], 0, 0);
            }
        }

        [Fact]
        public void FlushFailureDoesNotReplayBufferedBytesOnDispose()
        {
            RecordingFlushFailureStream inner = new RecordingFlushFailureStream();
            byte[] payload = new byte[] { 1, 2, 3, 4 };

            IOException error = Assert.Throws<IOException>(() =>
            {
                using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
                {
                    stream.Write(payload, 0, payload.Length);
                    stream.Flush();
                }
            });

            Assert.Equal("flush failed", error.Message);
            Assert.Single(inner.Writes);
            Assert.Equal(payload, inner.Writes[0]);
        }

        [Fact]
        public async Task AsyncFlushFailureDoesNotReplayBufferedBytesOnDispose()
        {
            RecordingFlushFailureStream inner = new RecordingFlushFailureStream();
            byte[] payload = new byte[] { 9, 8, 7, 6 };

            IOException error = await Assert.ThrowsAsync<IOException>(async () =>
            {
                using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
                {
                    await stream.WriteAsync(payload);
                    await stream.FlushAsync();
                }
            });

            Assert.Equal("flush failed", error.Message);
            Assert.Single(inner.Writes);
            Assert.Equal(payload, inner.Writes[0]);
        }

        [Fact]
        public void LengthIncludesBytesStillInTheWriteBuffer()
        {
            using (MemoryStream inner = new MemoryStream())
            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
            {
                Assert.Equal(0, stream.Length);

                byte[] payload = new byte[] { 1, 2, 3, 4 };
                stream.Write(payload, 0, payload.Length);

                Assert.Equal(payload.Length, stream.Length);
                Assert.Equal(payload.Length, stream.Position);
                Assert.Equal(0, inner.Length);

                stream.Flush();

                Assert.Equal(payload.Length, stream.Length);
                Assert.Equal(payload.Length, inner.Length);
            }
        }

        [Fact]
        public void LengthIncludesTheRemainderAfterTheBufferFlushes()
        {
            using (MemoryStream inner = new MemoryStream())
            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 4))
            {
                stream.Write(new byte[] { 1, 2, 3, 4, 5, 6 }, 0, 6);

                Assert.Equal(6, stream.Length);
                Assert.Equal(4, inner.Length);
                Assert.Equal(new byte[] { 1, 2, 3, 4 }, inner.ToArray());
            }
        }

        [Fact]
        public void LengthStaysAtTheBaseLengthWhenBufferedBytesDoNotExtendIt()
        {
            using (MemoryStream inner = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 }))
            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
            {
                stream.Write(new byte[] { 9, 8 }, 0, 2);

                Assert.Equal(5, stream.Length);
                Assert.Equal(2, stream.Position);
                Assert.Equal(5, inner.Length);
            }
        }

        [Fact]
        public void FlushFlushesTheBaseStreamWhenTheLocalBufferIsEmpty()
        {
            FlushCountingStream inner = new FlushCountingStream();

            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
            {
                stream.Flush();
                Assert.Equal(1, inner.FlushCount);
                Assert.Empty(inner.Written);

                stream.Write(new byte[] { 1, 2, 3 }, 0, 3);
                stream.Flush();
                Assert.Equal(2, inner.FlushCount);
                Assert.Equal(new byte[] { 1, 2, 3 }, inner.Written);

                stream.Flush();
                Assert.Equal(3, inner.FlushCount);
                Assert.Equal(new byte[] { 1, 2, 3 }, inner.Written);
            }
        }

        [Fact]
        public async Task FlushAsyncFlushesTheBaseStreamWhenTheLocalBufferIsEmpty()
        {
            FlushCountingStream inner = new FlushCountingStream();

            using (WriteBufferedStream stream = new WriteBufferedStream(inner, 16))
            {
                await stream.FlushAsync();
                Assert.Equal(1, inner.AsyncFlushCount);

                await stream.WriteAsync(new byte[] { 4, 5 });
                await stream.FlushAsync();
                Assert.Equal(2, inner.AsyncFlushCount);
                Assert.Equal(new byte[] { 4, 5 }, inner.Written);

                await stream.FlushAsync();
                Assert.Equal(3, inner.AsyncFlushCount);
                Assert.Equal(new byte[] { 4, 5 }, inner.Written);
            }
        }

        sealed class FlushCountingStream : Stream
        {
            readonly MemoryStream _written = new MemoryStream();

            public int FlushCount;
            public int AsyncFlushCount;

            public byte[] Written
            { get { return _written.ToArray(); } }

            public override bool CanRead
            { get { return false; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return true; } }

            public override long Length
            { get { return _written.Length; } }

            public override long Position
            {
                get { return _written.Position; }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            {
                FlushCount++;
            }

            public override Task FlushAsync(CancellationToken cancellationToken)
            {
                AsyncFlushCount++;
                return Task.CompletedTask;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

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
                _written.Write(buffer, offset, count);
            }
        }

        sealed class RecordingFlushFailureStream : Stream
        {
            public List<byte[]> Writes { get; } = new List<byte[]>();

            public override bool CanRead
            { get { return false; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return true; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            {
                throw new IOException("flush failed");
            }

            public override Task FlushAsync(CancellationToken cancellationToken)
            {
                return Task.FromException(new IOException("flush failed"));
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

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
                byte[] copy = new byte[count];
                Buffer.BlockCopy(buffer, offset, copy, 0, count);
                Writes.Add(copy);
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                Write(buffer, offset, count);
                return Task.CompletedTask;
            }

            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                Writes.Add(buffer.ToArray());
                return ValueTask.CompletedTask;
            }
        }
    }
}
