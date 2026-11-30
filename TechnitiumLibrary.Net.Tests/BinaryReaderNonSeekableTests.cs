using System;
using System.IO;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class BinaryReaderNonSeekableTests
    {
        const int MaxBufferLength = 16 * 1024 * 1024;
        const int ChunkLength = 64 * 1024; //mirrors the reader's private growth step

        sealed class NonSeekableStream : Stream
        {
            readonly byte[] _data;
            readonly int _maxRead;
            int _position;

            public NonSeekableStream(byte[] data, int maxRead = int.MaxValue)
            {
                _data = data;
                _maxRead = maxRead;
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

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                int n = Math.Min(Math.Min(count, _maxRead), _data.Length - _position);
                Buffer.BlockCopy(_data, _position, buffer, offset, n);
                _position += n;
                return n;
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
                throw new NotSupportedException();
            }
        }

        static byte[] Prefix(int length)
        {
            using (MemoryStream ms = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(ms))
            {
                writer.WriteLength(length);
                return ms.ToArray();
            }
        }

        static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] result = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, result, 0, a.Length);
            Buffer.BlockCopy(b, 0, result, a.Length, b.Length);
            return result;
        }

        static byte[] Pattern(int length)
        {
            byte[] data = new byte[length];
            for (int i = 0; i < data.Length; i++)
                data[i] = (byte)(i * 31 + 7);

            return data;
        }

        [Fact]
        public void ALargeLengthPrefixWithNoDataDoesNotAllocateTheClaimedLength()
        {
            byte[] wire = Concat(Prefix(MaxBufferLength), Pattern(100));

            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(wire)))
            {
                long before = GC.GetAllocatedBytesForCurrentThread();

                Assert.Throws<EndOfStreamException>(() => reader.ReadBuffer());

                long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
                Assert.True(allocated < 1024 * 1024, "Allocated " + allocated + " bytes for a truncated 16MB claim.");
            }
        }

        [Fact]
        public void ReadExactBytesDoesNotAllocateTheClaimedCountOnANonSeekableStream()
        {
            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(Pattern(100))))
            {
                long before = GC.GetAllocatedBytesForCurrentThread();

                Assert.Throws<EndOfStreamException>(() => reader.ReadExactBytes(MaxBufferLength));

                long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
                Assert.True(allocated < 1024 * 1024, "Allocated " + allocated + " bytes for a truncated 16MB request.");
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(ChunkLength)]
        [InlineData(ChunkLength + 1)]
        [InlineData(3 * ChunkLength + 17)]
        public void ANonSeekableStreamStillReturnsTheCompleteBuffer(int length)
        {
            byte[] payload = Pattern(length);

            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(Concat(Prefix(length), payload), maxRead: 1000)))
            {
                Assert.Equal(payload, reader.ReadBuffer());
            }

            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(payload, maxRead: 4093)))
            {
                Assert.Equal(payload, reader.ReadExactBytes(length));
            }
        }

        [Fact]
        public void ANonSeekableStreamRejectsALengthAboveTheMaximum()
        {
            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(Pattern(10))))
            {
                IOException error = Assert.Throws<IOException>(() => reader.ReadExactBytes(MaxBufferLength + 1));
                Assert.Equal("Encoded buffer length exceeds the allowed maximum.", error.Message);
            }
        }

        [Fact]
        public void ATruncatedMultiChunkBufferThrowsEndOfStream()
        {
            int length = 3 * ChunkLength;

            using (BinaryReader reader = new BinaryReader(new NonSeekableStream(Concat(Prefix(length), Pattern(length - 1)))))
                Assert.Throws<EndOfStreamException>(() => reader.ReadBuffer());
        }
    }
}
