using System;
using System.IO;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class X690DerTests
    {
        [Fact]
        public void IntegersDropRedundantLeadingZeros()
        {
            Assert.Equal(new byte[] { 0x02, 0x01, 0x01 }, EncodeInteger(new byte[] { 0x00, 0x01 }));
            Assert.Equal(new byte[] { 0x02, 0x02, 0x00, 0x80 }, EncodeInteger(new byte[] { 0x80 }));
            Assert.Equal(new byte[] { 0x02, 0x02, 0x00, 0x80 }, EncodeInteger(new byte[] { 0x00, 0x00, 0x80 }));
            Assert.Equal(new byte[] { 0x02, 0x01, 0x00 }, EncodeInteger(new byte[] { 0x00, 0x00 }));
        }

        [Fact]
        public void AnEmptyIntegerIsRejected()
        {
            Assert.Throws<ArgumentException>(() => EncodeInteger(Array.Empty<byte>()));
        }

        [Fact]
        public void AnEmptyIntegerContentIsRejectedOnDecode()
        {
            // INTEGER with zero-length content (X.690 §8.3.1).
            using (MemoryStream content = new MemoryStream())
            {
                content.WriteByte(0x02);
                content.WriteByte(0x00);
                content.WriteByte(0x02);
                content.WriteByte(0x01);
                content.WriteByte(0x01);

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPublicKey(WrapSequence(content.ToArray())));
                Assert.Contains("empty", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        [Fact]
        public void TrailingBytesInsideAnRsaPublicKeySequenceAreRejected()
        {
            using (MemoryStream content = new MemoryStream())
            {
                byte[] modulus = new byte[256];
                modulus[0] = 0x80;
                WriteInteger(content, modulus);
                WriteInteger(content, new byte[] { 1, 0, 1 });
                content.WriteByte(0x02);
                content.WriteByte(0x01);
                content.WriteByte(0x01); // trailing INTEGER

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPublicKey(WrapSequence(content.ToArray())));
                Assert.Contains("trailing", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        [Fact]
        public void Asn1NegativeIntegerContentIsRejected()
        {
            // Exponent 0x81 without a leading 0x00 pad is ASN.1-negative but was treated as unsigned 129.
            using (MemoryStream content = new MemoryStream())
            {
                byte[] modulus = new byte[256];
                modulus[0] = 0x80;
                WriteInteger(content, modulus);
                content.WriteByte(0x02);
                content.WriteByte(0x01);
                content.WriteByte(0x81);

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPublicKey(WrapSequence(content.ToArray())));
                Assert.Contains("non-negative", error.Message, StringComparison.OrdinalIgnoreCase);
            }
        }

        [Fact]
        public void UnpaddedHighBitModulusIsRejected()
        {
            using (MemoryStream content = new MemoryStream())
            {
                content.WriteByte(0x02);
                WriteLength(content, 256);
                content.WriteByte(0x80); // MSB set, no sign pad
                for (int i = 1; i < 256; i++)
                    content.WriteByte(0x00);

                WriteInteger(content, new byte[] { 1, 0, 1 });

                IOException error = Assert.Throws<IOException>(() => DEREncoding.DecodeRSAPublicKey(WrapSequence(content.ToArray())));
                Assert.Contains("non-negative", error.Message, StringComparison.OrdinalIgnoreCase);
            }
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

        [Fact]
        public void LongFormLengthIsBigEndian()
        {
            byte[] value = new byte[200];

            using (MemoryStream stream = new MemoryStream())
            {
                DEREncoding.Encode(DEREncodingASN1Type.OCTET_STRING, value, stream);
                byte[] encoded = stream.ToArray();

                Assert.Equal(0x04, encoded[0]);
                Assert.Equal(0x81, encoded[1]);
                Assert.Equal(200, encoded[2]);
            }
        }

        [Fact]
        public void LongFormLengthRoundTrips()
        {
            byte[] value = new byte[200];
            value[0] = 9;

            using (MemoryStream stream = new MemoryStream())
            {
                DEREncoding.Encode(DEREncodingASN1Type.OCTET_STRING, value, stream);
                stream.Position = 0;

                DEREncoding decoded = DEREncoding.Decode(stream);

                Assert.Equal(DEREncodingASN1Type.OCTET_STRING, decoded.Type);
                Assert.Equal(value, decoded.Value);
            }
        }

        [Fact]
        public void EmptyInputFailsClosed()
        {
            AssertFailsClosed(Array.Empty<byte>());
        }

        [Fact]
        public void MissingLengthFailsClosed()
        {
            AssertFailsClosed(new byte[] { 0x04 });
        }

        [Fact]
        public void AbsurdLengthFailsClosedWithoutAllocating()
        {
            AssertFailsClosed(new byte[] { 0x04, 0x84, 0x7F, 0xFF, 0xFF, 0xFF });
            AssertFailsClosed(new byte[] { 0x04, 0x84, 0x01, 0x00, 0x00, 0x01 });
        }

        static void AssertFailsClosed(byte[] data)
        {
            using (MemoryStream stream = new MemoryStream(data, false))
            {
                Exception error = Record.Exception(() => DEREncoding.Decode(stream));

                Assert.NotNull(error);
                Assert.True(error is FormatException || error is IOException, error.GetType().FullName);
                Assert.IsNotType<OutOfMemoryException>(error);
            }
        }

        static byte[] EncodeInteger(byte[] value)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DEREncoding.EncodeIntegerValue(value, stream);
                return stream.ToArray();
            }
        }
    }
}
