using System;
using System.IO;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class StreamWindowTests
    {
        [Fact]
        public void AWindowLargerThanInt32CanBeRead()
        {
            byte[] data = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
            OffsetStream window = new OffsetStream(new MemoryStream(data), 0, (long)int.MaxValue + 5, true);
            byte[] buffer = new byte[4];

            Assert.Equal(4, window.Read(buffer, 0, 4));
            Assert.Equal(new byte[] { 1, 2, 3, 4 }, buffer);
        }

        [Fact]
        public void ANegativeWindowPositionIsRejected()
        {
            OffsetStream window = new OffsetStream(new MemoryStream(new byte[] { 1, 2, 3, 4 }), 0, 4, true);

            Assert.Throws<ArgumentOutOfRangeException>(() => window.Position = -1);
        }

        [Fact]
        public void DisposingOnePipeEndStillReturnsBufferedBytes()
        {
            Pipe pipe = new Pipe();
            pipe.Stream1.Write(new byte[] { 9, 8, 7, 6, 5 }, 0, 5);

            byte[] first = new byte[2];
            Assert.Equal(2, pipe.Stream2.Read(first, 0, 2));
            Assert.Equal(new byte[] { 9, 8 }, first);

            pipe.Stream1.Dispose();

            byte[] rest = new byte[3];
            Assert.Equal(3, pipe.Stream2.Read(rest, 0, 3));
            Assert.Equal(new byte[] { 7, 6, 5 }, rest);
            Assert.Equal(0, pipe.Stream2.Read(rest, 0, 3));
        }

        [Fact]
        public void DisposeStillFlushesBufferedBytes()
        {
            FlushProbeStream probe = new FlushProbeStream();

            using (WriteBufferedStream stream = new WriteBufferedStream(probe, 16))
            {
                stream.Write(new byte[] { 4, 5, 6 }, 0, 3);
            }

            Assert.Equal(new byte[] { 4, 5, 6 }, probe.Written);
            Assert.True(probe.Disposed);
        }

        [Fact]
        public void DisposeSurfacesFlushFailure()
        {
            FlushProbeStream probe = new FlushProbeStream();
            probe.ThrowOnFlush = true;
            WriteBufferedStream stream = new WriteBufferedStream(probe, 8);
            stream.Write(new byte[] { 1, 2, 3 }, 0, 3);

            IOException ex = Assert.Throws<IOException>(() => stream.Dispose());

            Assert.Equal("flush failed", ex.Message);
            Assert.Equal(new byte[] { 1, 2, 3 }, probe.Written);
            Assert.True(probe.Disposed);
            stream.Dispose();
        }

        [Fact]
        public void DisposeKeepsTheFlushFailureWhenTheBaseStreamAlsoFails()
        {
            FlushProbeStream probe = new FlushProbeStream();
            probe.ThrowOnFlush = true;
            probe.ThrowOnDispose = true;
            WriteBufferedStream stream = new WriteBufferedStream(probe, 8);
            stream.Write(new byte[] { 9 }, 0, 1);

            IOException ex = Assert.Throws<IOException>(() => stream.Dispose());

            Assert.Equal("flush failed", ex.Message);
            Assert.True(probe.Disposed);
        }

        [Fact]
        public void ConstructorRejectsANonPositiveBufferSize()
        {
            using (MemoryStream baseStream = new MemoryStream())
            {
                ArgumentOutOfRangeException zero = Assert.Throws<ArgumentOutOfRangeException>(() => new WriteBufferedStream(baseStream, 0));
                ArgumentOutOfRangeException negative = Assert.Throws<ArgumentOutOfRangeException>(() => new WriteBufferedStream(baseStream, -1));

                Assert.Equal("bufferSize", zero.ParamName);
                Assert.Equal("bufferSize", negative.ParamName);
            }
        }

        sealed class FlushProbeStream : Stream
        {
            readonly MemoryStream _written = new MemoryStream();

            public bool ThrowOnFlush;
            public bool ThrowOnDispose;
            public bool Disposed;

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
                if (ThrowOnFlush)
                    throw new IOException("flush failed");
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

            protected override void Dispose(bool disposing)
            {
                Disposed = true;

                if (ThrowOnDispose)
                    throw new IOException("dispose failed");
            }
        }
    }
}
