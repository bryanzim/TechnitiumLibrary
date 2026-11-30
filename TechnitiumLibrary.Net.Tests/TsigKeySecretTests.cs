using System;
using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TsigKeySecretTests
    {
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("\t\r\n")]
        public void EmptyNullOrWhitespaceSecretsAreRejected(string secret)
        {
            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", secret, TsigAlgorithm.HMAC_SHA256));
            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", secret, "hmac-sha256"));
        }

        [Fact]
        public void ASecretThatDecodesToFewerThanSixteenBytesIsRejected()
        {
            string shortBase64 = Convert.ToBase64String(new byte[15]);

            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", shortBase64, TsigAlgorithm.HMAC_SHA256));
            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", shortBase64, "hmac-sha256"));
        }

        [Fact]
        public void ASecretThatDecodesToExactlySixteenBytesIsAccepted()
        {
            TsigKey key = new TsigKey("k.example", Convert.ToBase64String(new byte[16]), TsigAlgorithm.HMAC_SHA256);

            Assert.Equal(Convert.ToBase64String(new byte[16]), key.SharedSecret);
        }

        [Fact]
        public void ALegacyNonBase64SecretIsMeasuredByItsUtf8Length()
        {
            // "short!" is not valid base64 (length/charset) so it is used as UTF-8 and is too short
            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", "short!", TsigAlgorithm.HMAC_SHA256));

            // 16 UTF-8 bytes, not valid base64 because of '!'
            TsigKey key = new TsigKey("k.example", "sixteen-bytes!!!!", TsigAlgorithm.HMAC_SHA256);
            Assert.NotNull(key);
        }

        [Fact]
        public void AShortBase64LookingSecretIsMeasuredAfterDecoding()
        {
            // valid base64 that decodes to 3 bytes even though the string has 4 characters
            Assert.Throws<ArgumentException>(() => new TsigKey("k.example", "abcd", TsigAlgorithm.HMAC_SHA256));
        }

        [Theory]
        [InlineData(TsigAlgorithm.HMAC_SHA256)]
        [InlineData(TsigAlgorithm.HMAC_SHA384)]
        [InlineData(TsigAlgorithm.HMAC_SHA512)]
        public void GeneratedKeysSatisfyTheMinimumLength(TsigAlgorithm algorithm)
        {
            TsigKey key = new TsigKey("k.example", algorithm);

            Assert.True(Convert.FromBase64String(key.SharedSecret).Length >= TsigKey.MinimumSharedSecretLength);
        }
    }
}
