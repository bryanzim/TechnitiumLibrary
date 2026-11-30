using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class PemLineLimitTests
    {
        const int MaxPemLength = 16 * 1024 * 1024;

        [Fact]
        public void AHugePemLineIsRejected()
        {
            byte[] header = Encoding.ASCII.GetBytes("-----BEGIN RSA PUBLIC KEY-----\n");

            using (HugeLineStream stream = new HugeLineStream(header, MaxPemLength))
            {
                FormatException error = Assert.Throws<FormatException>(() => PEMFormat.ReadRSAPublicKey(stream));
                Assert.Contains("maximum", error.Message);
                Assert.InRange(stream.BytesRead, MaxPemLength, MaxPemLength + 256);
            }
        }

        sealed class HugeLineStream : Stream
        {
            readonly byte[] _header;
            readonly int _limit;
            long _read;

            public HugeLineStream(byte[] header, int limit)
            {
                _header = header;
                _limit = limit;
            }

            public long BytesRead
            { get { return _read; } }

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
                if (count <= 0)
                    return 0;

                buffer[offset] = (byte)ReadByte();
                return 1;
            }

            public override int ReadByte()
            {
                long stop = _header.Length + (long)_limit + (1024 * 1024);
                if (_read >= stop)
                    throw new InvalidOperationException("PEM parser read past the line cap.");

                int value = (_read < _header.Length) ? _header[_read] : (byte)'A';
                _read++;
                return value;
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
    }
}
