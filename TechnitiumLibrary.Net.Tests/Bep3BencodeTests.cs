using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Bep3BencodeTests
    {
        [Fact]
        public void IntegersRejectLeadingZerosAndANegativeZero()
        {
            Assert.Equal(0, Bencoding.Decode(Encoding.ASCII.GetBytes("i0e")).ValueInteger);
            Assert.Equal(3, Bencoding.Decode(Encoding.ASCII.GetBytes("i3e")).ValueInteger);
            Assert.Equal(-3, Bencoding.Decode(Encoding.ASCII.GetBytes("i-3e")).ValueInteger);
            Assert.Equal(long.MaxValue, Bencoding.Decode(Encoding.ASCII.GetBytes("i9223372036854775807e")).ValueInteger);
            Assert.Equal(long.MinValue, Bencoding.Decode(Encoding.ASCII.GetBytes("i-9223372036854775808e")).ValueInteger);
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i9223372036854775808e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i-9223372036854775809e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i03e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i-0e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i+1e")));
        }

        [Fact]
        public void ADictionaryTerminatorIsNotAValue()
        {
            Assert.Throws<Exception>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("d1:aee")));
        }

        [Fact]
        public void StringLengthsAreDigits()
        {
            Assert.Equal("spam", Bencoding.Decode(Encoding.ASCII.GetBytes("4:spam")).ValueString);
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("4 :spam")));
        }

        [Fact]
        public void ConstructedStringAndIntegerRoundTrip()
        {
            Assert.Equal("spam", new Bencoding(BencodingType.String, "spam").ValueString);
            Assert.Equal(3, new Bencoding(BencodingType.Integer, 3).ValueInteger);

            using (MemoryStream encoded = new MemoryStream())
            {
                new Bencoding(BencodingType.Integer, long.MinValue).Encode(encoded);
                Assert.Equal(long.MinValue, Bencoding.Decode(encoded.ToArray()).ValueInteger);
            }
        }

        [Fact]
        public void NestingDepthAndOversizedStringsAreRejected()
        {
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes(new string('l', 65) + new string('e', 65))));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("999999999:")));
            Assert.Throws<EndOfStreamException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("4:sp")));
        }

        [Fact]
        public void ALongLengthPrefixIsRejectedBeforeTheBody()
        {
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes(new string('9', 10000) + ":")));
        }
    }
}
