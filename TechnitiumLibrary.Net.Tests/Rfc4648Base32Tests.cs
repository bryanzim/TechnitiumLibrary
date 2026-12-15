using System;
using System.Text;
using TechnitiumLibrary;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc4648Base32Tests
    {
        [Theory]
        [InlineData("", "")]
        [InlineData("f", "MY======")]
        [InlineData("fo", "MZXQ====")]
        [InlineData("foo", "MZXW6===")]
        [InlineData("foob", "MZXW6YQ=")]
        [InlineData("fooba", "MZXW6YTB")]
        [InlineData("foobar", "MZXW6YTBOI======")]
        public void EncodeAndDecodeMatchTheRfcVectors(string text, string encoded)
        {
            byte[] data = Encoding.ASCII.GetBytes(text);

            Assert.Equal(encoded, Base32.ToBase32String(data));
            Assert.Equal(data, Base32.FromBase32String(encoded));
            Assert.Equal(data, Base32.FromBase32String(encoded.TrimEnd('=')));
        }

        [Theory]
        [InlineData("AA=")]
        [InlineData("AAAAAAAA======")]
        [InlineData("MY====")]
        public void PaddingThatDoesNotMatchTheQuantumIsRejected(string encoded)
        {
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String(encoded));
        }

        [Fact]
        public void NonZeroUnusedPaddingBitsAreRejected()
        {
            Assert.Equal(new byte[] { (byte)'f' }, Base32.FromBase32String("MY======"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String("MZ======"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String("MZ"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String("AAAB===="));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String("AAAAB==="));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32String("AAAAAAB="));
        }

        [Theory]
        [InlineData("", "")]
        [InlineData("f", "CO======")]
        [InlineData("fo", "CPNG====")]
        [InlineData("foo", "CPNMU===")]
        [InlineData("foob", "CPNMUOG=")]
        [InlineData("fooba", "CPNMUOJ1")]
        [InlineData("foobar", "CPNMUOJ1E8======")]
        public void EncodeAndDecodeMatchTheBase32HexRfcVectors(string text, string encoded)
        {
            byte[] data = Encoding.ASCII.GetBytes(text);

            Assert.Equal(encoded, Base32.ToBase32HexString(data));
            Assert.Equal(data, Base32.FromBase32HexString(encoded));
            Assert.Equal(data, Base32.FromBase32HexString(encoded.TrimEnd('=')));
        }

        [Theory]
        [InlineData("AA=")]
        [InlineData("AAAAAAAA======")]
        [InlineData("CO====")]
        public void Base32HexPaddingThatDoesNotMatchTheQuantumIsRejected(string encoded)
        {
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString(encoded));
        }

        [Fact]
        public void Base32HexNonZeroUnusedPaddingBitsAreRejected()
        {
            Assert.Equal(new byte[] { (byte)'f' }, Base32.FromBase32HexString("CO======"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString("CP======"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString("CP"));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString("0001===="));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString("00001==="));
            Assert.Throws<ArgumentException>(() => Base32.FromBase32HexString("0000001="));
        }
    }
}
