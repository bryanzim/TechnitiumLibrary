using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RsaPrivateKeyPemDerBoundTests
    {
        [Theory]
        [InlineData(8)]
        [InlineData(1024)]
        [InlineData(2047)]
        public void UndersizedModulusIsRejected(int bits)
        {
            byte[] der = Pkcs1PrivateKey(bits);

            CryptoException derError = Assert.Throws<CryptoException>(() => DEREncoding.DecodeRSAPrivateKey(der));
            Assert.Contains("at least", derError.Message);

            using (MemoryStream stream = new MemoryStream(ToPem(der)))
            {
                CryptoException pemError = Assert.Throws<CryptoException>(() => PEMFormat.ReadRSAPrivateKey(stream));
                Assert.Contains("at least", pemError.Message);
            }
        }

        [Theory]
        [InlineData(16385)]
        [InlineData(32768)]
        public void OversizedModulusIsRejected(int bits)
        {
            byte[] der = Pkcs1PrivateKey(bits);

            CryptoException derError = Assert.Throws<CryptoException>(() => DEREncoding.DecodeRSAPrivateKey(der));
            Assert.Contains("at most", derError.Message);

            using (MemoryStream stream = new MemoryStream(ToPem(der)))
            {
                CryptoException pemError = Assert.Throws<CryptoException>(() => PEMFormat.ReadRSAPrivateKey(stream));
                Assert.Contains("at most", pemError.Message);
            }
        }

        [Theory]
        [InlineData(2048)]
        [InlineData(16384)]
        public void ModulusAtTheBoundsIsAccepted(int bits)
        {
            byte[] der = Pkcs1PrivateKey(bits);
            int modulusBytes = (bits + 7) / 8;

            RSAParameters fromDer = DEREncoding.DecodeRSAPrivateKey(der);
            Assert.Equal(modulusBytes, fromDer.Modulus.Length);

            using (MemoryStream stream = new MemoryStream(ToPem(der)))
            {
                RSAParameters fromPem = PEMFormat.ReadRSAPrivateKey(stream);
                Assert.Equal(modulusBytes, fromPem.Modulus.Length);
            }
        }

        [Theory]
        [InlineData(1024)]
        [InlineData(2047)]
        public void UndersizedPublicModulusIsRejected(int bits)
        {
            byte[] der = Pkcs1PublicKey(bits);

            CryptoException derError = Assert.Throws<CryptoException>(() => DEREncoding.DecodeRSAPublicKey(der));
            Assert.Contains("at least", derError.Message);

            using (MemoryStream stream = new MemoryStream(ToPublicPem(der)))
            {
                CryptoException pemError = Assert.Throws<CryptoException>(() => PEMFormat.ReadRSAPublicKey(stream));
                Assert.Contains("at least", pemError.Message);
            }
        }

        [Fact]
        public void NonCanonicalIntegerPaddingIsRejected()
        {
            using (MemoryStream content = new MemoryStream())
            {
                content.WriteByte(0x02);
                content.WriteByte(0x02);
                content.WriteByte(0x00);
                content.WriteByte(0x01); // unnecessary leading zero
                WriteInteger(content, new byte[] { 1, 0, 1 });

                Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPublicKey(WrapSequence(content.ToArray())));
            }
        }

        [Fact]
        public void NonCanonicalPrivateKeyVersionIsRejected()
        {
            using (MemoryStream content = new MemoryStream())
            {
                content.WriteByte(0x02);
                content.WriteByte(0x02);
                content.WriteByte(0x00);
                content.WriteByte(0x00); // multi-byte zero version

                WriteInteger(content, ModulusBytes(2048));
                WriteInteger(content, new byte[] { 1, 0, 1 });
                for (int i = 0; i < 6; i++)
                    WriteInteger(content, new byte[] { 1 });

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPrivateKey(WrapSequence(content.ToArray())));
                Assert.Contains("version", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        [Fact]
        public void TrailingBytesInsideAnRsaPrivateKeySequenceAreRejected()
        {
            using (MemoryStream content = new MemoryStream())
            {
                WriteInteger(content, new byte[] { 0 });
                WriteInteger(content, ModulusBytes(2048));
                WriteInteger(content, new byte[] { 1, 0, 1 });
                for (int i = 0; i < 6; i++)
                    WriteInteger(content, new byte[] { 1 });

                WriteInteger(content, new byte[] { 1 }); // trailing INTEGER

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPrivateKey(WrapSequence(content.ToArray())));
                Assert.Contains("trailing", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        static byte[] Pkcs1PrivateKey(int modulusBits)
        {
            byte[] modulus = ModulusBytes(modulusBits);

            using (MemoryStream content = new MemoryStream())
            {
                WriteInteger(content, new byte[] { 0 });
                WriteInteger(content, modulus);
                WriteInteger(content, new byte[] { 1, 0, 1 }); // e = 65537

                for (int i = 0; i < 6; i++)
                    WriteInteger(content, new byte[] { 1 });

                return WrapSequence(content.ToArray());
            }
        }

        static byte[] Pkcs1PublicKey(int modulusBits)
        {
            using (MemoryStream content = new MemoryStream())
            {
                WriteInteger(content, ModulusBytes(modulusBits));
                WriteInteger(content, new byte[] { 1, 0, 1 });
                return WrapSequence(content.ToArray());
            }
        }

        static byte[] ModulusBytes(int modulusBits)
        {
            byte[] modulus = new byte[(modulusBits + 7) / 8];
            int unused = (modulus.Length * 8) - modulusBits;
            modulus[0] = (byte)(0x80 >> unused);
            return modulus;
        }

        static byte[] WrapSequence(byte[] body)
        {
            using (MemoryStream sequence = new MemoryStream())
            {
                sequence.WriteByte(0x30);
                WriteLength(sequence, body.Length);
                sequence.Write(body, 0, body.Length);
                return sequence.ToArray();
            }
        }

        static void WriteInteger(Stream stream, byte[] unsigned)
        {
            int start = 0;
            while ((start < (unsigned.Length - 1)) && (unsigned[start] == 0))
                start++;

            bool pad = (unsigned[start] & 0x80) != 0;
            int length = (unsigned.Length - start) + (pad ? 1 : 0);

            stream.WriteByte(0x02);
            WriteLength(stream, length);
            if (pad)
                stream.WriteByte(0);

            stream.Write(unsigned, start, unsigned.Length - start);
        }

        static void WriteLength(Stream stream, int length)
        {
            if (length < 128)
            {
                stream.WriteByte((byte)length);
                return;
            }

            if (length <= 0xFF)
            {
                stream.WriteByte(0x81);
                stream.WriteByte((byte)length);
                return;
            }

            stream.WriteByte(0x82);
            stream.WriteByte((byte)(length >> 8));
            stream.WriteByte((byte)length);
        }

        static byte[] ToPem(byte[] der)
        {
            return ToPem(der, "RSA PRIVATE KEY");
        }

        static byte[] ToPublicPem(byte[] der)
        {
            return ToPem(der, "RSA PUBLIC KEY");
        }

        static byte[] ToPem(byte[] der, string label)
        {
            string base64 = Convert.ToBase64String(der);
            StringBuilder builder = new StringBuilder();
            builder.Append("-----BEGIN ").Append(label).Append("-----\n");

            for (int offset = 0; offset < base64.Length; offset += 64)
            {
                int count = Math.Min(64, base64.Length - offset);
                builder.Append(base64, offset, count);
                builder.Append('\n');
            }

            builder.Append("-----END ").Append(label).Append("-----\n");
            return Encoding.ASCII.GetBytes(builder.ToString());
        }
    }
}
