using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class PemFormatTests
    {
        [Fact]
        public void PrivateKeyReadLeavesTrailingBytesOnTheStream()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                RSAParameters parameters = rsa.ExportParameters(true);
                AssertTrailingBytesRemain(parameters, true, stream => PEMFormat.WriteRSAPrivateKey(parameters, stream), PEMFormat.ReadRSAPrivateKey);
            }
        }

        [Fact]
        public void PublicKeyReadLeavesTrailingBytesOnTheStream()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                RSAParameters parameters = rsa.ExportParameters(false);
                AssertTrailingBytesRemain(parameters, false, stream => PEMFormat.WriteRSAPublicKey(parameters, stream), PEMFormat.ReadRSAPublicKey);
            }
        }

        [Fact]
        public void PemReadAcceptsCarriageReturnsAndALeadingBom()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                RSAParameters parameters = rsa.ExportParameters(false);
                byte[] trailer = Encoding.ASCII.GetBytes("AFTER-PEM");

                using (MemoryStream written = new MemoryStream())
                {
                    PEMFormat.WriteRSAPublicKey(parameters, written);
                    byte[] pem = written.ToArray();
                    byte[] crlf = Encoding.ASCII.GetBytes("\r\n");
                    byte[] lf = Encoding.ASCII.GetBytes("\n");

                    using (MemoryStream stream = new MemoryStream())
                    {
                        stream.WriteByte(0xEF);
                        stream.WriteByte(0xBB);
                        stream.WriteByte(0xBF);
                        stream.Write(Replace(pem, lf, crlf));
                        stream.Write(trailer, 0, trailer.Length);
                        stream.Position = 0;

                        RSAParameters actual = PEMFormat.ReadRSAPublicKey(stream);
                        Assert.Equal(parameters.Modulus, actual.Modulus);
                        Assert.Equal(parameters.Exponent, actual.Exponent);

                        byte[] rest = new byte[trailer.Length];
                        Assert.Equal(trailer.Length, stream.Read(rest, 0, rest.Length));
                        Assert.Equal(trailer, rest);
                    }
                }
            }
        }

        static void AssertTrailingBytesRemain(RSAParameters parameters, bool includePrivate, Action<Stream> write, Func<Stream, RSAParameters> read)
        {
            byte[] trailer = new byte[2048];
            for (int i = 0; i < trailer.Length; i++)
                trailer[i] = (byte)(i * 17 + 3);

            using (MemoryStream stream = new MemoryStream())
            {
                write(stream);
                long pemLength = stream.Length;
                stream.Write(trailer, 0, trailer.Length);
                stream.Position = 0;

                RSAParameters actual = read(stream);
                AssertParameters(parameters, actual, includePrivate);
                Assert.Equal(pemLength, stream.Position);

                byte[] rest = new byte[trailer.Length];
                Assert.Equal(trailer.Length, stream.Read(rest, 0, rest.Length));
                Assert.Equal(trailer, rest);
            }

            using (MemoryStream stream = new MemoryStream())
            {
                stream.Write(new byte[] { 1, 2, 3, 4 }, 0, 4);
                write(stream);
                stream.Write(trailer, 0, trailer.Length);
                stream.Position = 4;

                using (ForwardOnlyStream forward = new ForwardOnlyStream(stream))
                {
                    RSAParameters actual = read(forward);
                    AssertParameters(parameters, actual, includePrivate);

                    byte[] rest = new byte[trailer.Length];
                    Assert.Equal(trailer.Length, forward.Read(rest, 0, rest.Length));
                    Assert.Equal(trailer, rest);
                }
            }
        }

        static void AssertParameters(RSAParameters expected, RSAParameters actual, bool includePrivate)
        {
            Assert.Equal(expected.Modulus, actual.Modulus);
            Assert.Equal(expected.Exponent, actual.Exponent);

            if (includePrivate)
            {
                Assert.Equal(expected.D, actual.D);
                Assert.Equal(expected.P, actual.P);
                Assert.Equal(expected.Q, actual.Q);
            }
        }

        static byte[] Replace(byte[] value, byte[] oldValue, byte[] newValue)
        {
            using (MemoryStream output = new MemoryStream())
            {
                int i = 0;
                while (i < value.Length)
                {
                    if ((i + oldValue.Length <= value.Length) && Matches(value, i, oldValue))
                    {
                        output.Write(newValue, 0, newValue.Length);
                        i += oldValue.Length;
                    }
                    else
                    {
                        output.WriteByte(value[i]);
                        i++;
                    }
                }

                return output.ToArray();
            }
        }

        static bool Matches(byte[] value, int offset, byte[] pattern)
        {
            for (int i = 0; i < pattern.Length; i++)
            {
                if (value[offset + i] != pattern[i])
                    return false;
            }

            return true;
        }

        sealed class ForwardOnlyStream : Stream
        {
            readonly Stream _inner;

            public ForwardOnlyStream(Stream inner)
            {
                _inner = inner;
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
                throw new NotSupportedException();
            }
        }
    }
}
