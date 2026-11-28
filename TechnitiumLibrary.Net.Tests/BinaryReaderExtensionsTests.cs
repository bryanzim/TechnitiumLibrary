using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class BinaryReaderExtensionsTests
    {
        const int MaxBufferLength = 16 * 1024 * 1024;

        [Fact]
        public void SeekableStreamRejectsABufferLongerThanTheMaximum()
        {
            int tooLarge = MaxBufferLength + 1;

            using (MemoryStream prefix = new MemoryStream())
            {
                using (BinaryWriter writer = new BinaryWriter(prefix, Encoding.UTF8, true))
                    writer.WriteLength(tooLarge);

                prefix.Position = 0;

                using (ReportedLengthStream stream = new ReportedLengthStream(prefix, prefix.Length + tooLarge))
                using (BinaryReader reader = new BinaryReader(stream))
                {
                    IOException error = Assert.Throws<IOException>(() => reader.ReadBuffer());
                    Assert.Equal("Encoded buffer length exceeds the allowed maximum.", error.Message);
                }
            }

            using (MemoryStream inner = new MemoryStream(new byte[] { 1, 2, 3, 4 }))
            using (ReportedLengthStream stream = new ReportedLengthStream(inner, tooLarge + 8))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                IOException error = Assert.Throws<IOException>(() => reader.ReadExactBytes(tooLarge));
                Assert.Equal("Encoded buffer length exceeds the allowed maximum.", error.Message);
            }
        }

        [Fact]
        public void SeekableStreamStillRejectsALengthPastTheRemainingBytes()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                using (BinaryWriter writer = new BinaryWriter(stream, Encoding.UTF8, true))
                    writer.WriteLength(32);

                stream.Position = 0;

                using (BinaryReader reader = new BinaryReader(stream))
                    Assert.Throws<EndOfStreamException>(() => reader.ReadBuffer());
            }
        }

        [Fact]
        public void SeekableStreamStillReadsABufferWithinTheMaximum()
        {
            byte[] payload = new byte[] { 4, 5, 6, 7 };

            using (MemoryStream stream = new MemoryStream())
            {
                using (BinaryWriter writer = new BinaryWriter(stream, Encoding.UTF8, true))
                    writer.WriteBuffer(payload);

                stream.Position = 0;

                using (BinaryReader reader = new BinaryReader(stream))
                    Assert.Equal(payload, reader.ReadBuffer());
            }
        }

        sealed class ReportedLengthStream : Stream
        {
            readonly Stream _inner;
            readonly long _length;

            public ReportedLengthStream(Stream inner, long length)
            {
                _inner = inner;
                _length = length;
            }

            public override bool CanRead
            { get { return _inner.CanRead; } }

            public override bool CanSeek
            { get { return true; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { return _length; } }

            public override long Position
            {
                get { return _inner.Position; }
                set { _inner.Position = value; }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return _inner.Read(buffer, offset, count);
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                return _inner.Seek(offset, origin);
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
