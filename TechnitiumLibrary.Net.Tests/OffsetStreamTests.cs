using System;
using System.IO;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class OffsetStreamTests
    {
        [Fact]
        public void NonZeroOffsetRequiresASeekableBaseStream()
        {
            using (MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 }))
            using (NonSeekableStream stream = new NonSeekableStream(source))
            {
                Assert.Throws<ArgumentException>(() => new OffsetStream(stream, 1, 2));
            }
        }

        [Fact]
        public void ZeroOffsetCanReadANonSeekableBaseStream()
        {
            using (MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 }))
            using (NonSeekableStream stream = new NonSeekableStream(source))
            using (OffsetStream window = new OffsetStream(stream, 0, 2))
            {
                byte[] buffer = new byte[2];

                Assert.Equal(2, window.Read(buffer, 0, buffer.Length));
                Assert.Equal(new byte[] { 1, 2 }, buffer);
            }
        }

        [Fact]
        public void SeekableBaseStreamStillHonorsANonZeroOffset()
        {
            using (MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 }))
            using (OffsetStream window = new OffsetStream(source, 2, 2))
            {
                byte[] buffer = new byte[2];

                Assert.Equal(2, window.Read(buffer, 0, buffer.Length));
                Assert.Equal(new byte[] { 3, 4 }, buffer);
            }
        }

        sealed class NonSeekableStream : Stream
        {
            readonly Stream _inner;

            public NonSeekableStream(Stream inner)
            {
                _inner = inner;
            }

            public override bool CanRead
            { get { return _inner.CanRead; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return _inner.CanWrite; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            {
                _inner.Flush();
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return _inner.Read(buffer, offset, count);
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
                _inner.Write(buffer, offset, count);
            }
        }
    }
}
