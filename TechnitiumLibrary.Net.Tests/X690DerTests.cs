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
