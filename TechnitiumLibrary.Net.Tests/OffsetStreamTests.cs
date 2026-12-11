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
        public void NegativeWriteCountThrows()
        {
            using (MemoryStream source = new MemoryStream())
            using (OffsetStream window = new OffsetStream(source, 0, 0, false))
            {
                Assert.Throws<ArgumentOutOfRangeException>(() => window.Write(new byte[4], 0, -1));
                window.Write(new byte[4], 0, 0);
            }
        }

        [Fact]
        public void WritableSeekPastTheEndExtendsTheWindowLikePosition()
        {
            byte[] data = new byte[] { 1, 2, 3, 4 };

            using (MemoryStream source = Expandable(data))
            using (OffsetStream window = new OffsetStream(source, 0, data.Length, false))
            {
                window.Position = 6;
                Assert.Equal(6, window.Position);
                Assert.Equal(6, window.Length);
            }

            using (MemoryStream source = Expandable(data))
            using (OffsetStream window = new OffsetStream(source, 0, data.Length, false))
            {
                Assert.Equal(6, window.Seek(6, SeekOrigin.Begin));
                Assert.Equal(6, window.Position);
                Assert.Equal(6, window.Length);

                window.Write(new byte[] { 9 }, 0, 1);
                Assert.Equal(7, window.Position);
                Assert.Equal(7, window.Length);

                window.Position = 6;
                byte[] one = new byte[1];
                Assert.Equal(1, window.Read(one, 0, 1));
                Assert.Equal(9, one[0]);
            }

            using (MemoryStream source = Expandable(new byte[] { 9, 8, 7, 6, 5 }))
            using (OffsetStream window = new OffsetStream(source, 1, 3, false))
            {
                Assert.Equal(4, window.Seek(1, SeekOrigin.End));
                Assert.Equal(4, window.Position);
                Assert.Equal(4, window.Length);
                Assert.Equal(5, source.Position);

                window.Position = 2;
                Assert.Equal(2, window.Position);
                Assert.Equal(4, window.Length);
                Assert.Equal(3, source.Position);
            }
        }

        [Fact]
        public void ReadOnlySeekPastTheEndIsRejectedLikePosition()
        {
            using (MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3, 4 }))
            using (OffsetStream window = new OffsetStream(source, 0, 4, true))
            {
                Assert.Throws<EndOfStreamException>(() => window.Position = 5);
                Assert.Throws<EndOfStreamException>(() => window.Seek(5, SeekOrigin.Begin));
                Assert.Throws<EndOfStreamException>(() => window.Seek(1, SeekOrigin.End));

                Assert.Equal(4, window.Seek(0, SeekOrigin.End));
                Assert.Equal(4, window.Position);
                Assert.Equal(4, window.Length);

                window.Position = 1;
                Assert.Equal(3, window.Seek(2, SeekOrigin.Current));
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

        static MemoryStream Expandable(byte[] data)
        {
            MemoryStream stream = new MemoryStream();
            stream.Write(data, 0, data.Length);
            stream.Position = 0;
            return stream;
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
