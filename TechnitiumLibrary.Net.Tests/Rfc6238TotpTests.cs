using System;
using System.Text;
using TechnitiumLibrary;
using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc6238TotpTests
    {
        [Theory]
        [InlineData(0, "755224")]
        [InlineData(30, "287082")]
        [InlineData(59, "94287082")]
        [InlineData(1111111109, "07081804")]
        [InlineData(1111111111, "14050471")]
        [InlineData(1234567890, "89005924")]
        [InlineData(2000000000, "69279037")]
        public void TimeStepMatchesTheRfcVector(long unixTime, string expected)
        {
            int digits = expected.Length;
            Authenticator authenticator = Create(digits);
            DateTime utc = DateTime.UnixEpoch.AddSeconds(unixTime);

            Assert.Equal(expected, authenticator.GetTOTP(utc));
            Assert.Equal(expected, authenticator.GetTOTP(DateTime.SpecifyKind(utc, DateTimeKind.Unspecified)));
            Assert.Equal(expected, authenticator.GetTOTP(utc.ToLocalTime()));
        }

        [Fact]
        public void KeyUriEncodesSpacesAndRejectsAMissingValue()
        {
            string secret = Base32.ToBase32String(Encoding.ASCII.GetBytes("12345678901234567890"), true);
            AuthenticatorKeyUri uri = new AuthenticatorKeyUri("totp", "Foo Bar", "user", secret);

            Assert.Contains("Foo%20Bar", uri.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("Foo+Bar", uri.ToString(), StringComparison.Ordinal);

            AuthenticatorKeyUri parsed = AuthenticatorKeyUri.Parse(uri.ToString());
            Assert.Equal("Foo Bar", parsed.Issuer);
            Assert.Equal("user", parsed.AccountName);

            Assert.Throws<ArgumentOutOfRangeException>(() => new AuthenticatorKeyUri("totp", "Example", "alice", secret, period: 0));
            Assert.Throws<ArgumentException>(() => AuthenticatorKeyUri.Parse("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer"));
        }

        [Fact]
        public void TotpValidationCapsTheFudgeWindow()
        {
            Assert.Equal(2, Authenticator.MaxTotpFudge);

            Authenticator authenticator = Create(6);
            string current = authenticator.GetTOTP();
#pragma warning disable CS0618 // IsTOTPValid is obsolete; still exercised for compatibility.
            Assert.True(authenticator.IsTOTPValid(current));
            Assert.False(authenticator.IsTOTPValid(current)); // consumes the step like TryValidateTOTP

            string farFuture = authenticator.GetTOTP(DateTime.UtcNow.AddSeconds(authenticator.KeyUri.Period * 10));
            Assert.False(authenticator.IsTOTPValid(farFuture, 255));
#pragma warning restore CS0618
        }

        [Fact]
        public void TryValidateTotpRejectsReplayOfTheSameStep()
        {
            using (Authenticator authenticator = Create(8))
            {
                string current = authenticator.GetTOTP();
                Assert.True(authenticator.TryValidateTOTP(current, out long step));
                Assert.True(step >= 0);
                Assert.False(authenticator.TryValidateTOTP(current, out _));
                Assert.Equal(step, authenticator.LastAcceptedStep);
            }
        }

        [Fact]
        public void SecretsMustBeAtLeastOneHundredTwentyEightBits()
        {
            Assert.Equal(16, AuthenticatorKeyUri.MinSecretBytes);
            Assert.Equal(20, AuthenticatorKeyUri.DefaultSecretBytes);

            Assert.Throws<ArgumentException>(() => new AuthenticatorKeyUri("totp", "Example", "user", "AAAA"));
            Assert.Throws<ArgumentException>(() => AuthenticatorKeyUri.Parse("otpauth://totp/Example:user?secret=&issuer=Example"));
            Assert.Throws<ArgumentOutOfRangeException>(() => AuthenticatorKeyUri.Generate("Example", "user", keySize: 8));
            string strongSecret = Base32.ToBase32String(Encoding.ASCII.GetBytes("12345678901234567890"), true);
            Assert.Throws<NotSupportedException>(() => new AuthenticatorKeyUri("totp", "Example", "user", strongSecret, algorithm: "MD5"));

            AuthenticatorKeyUri generated = AuthenticatorKeyUri.Generate("Example", "user");
            Assert.True(Base32.FromBase32String(generated.Secret).Length >= AuthenticatorKeyUri.MinSecretBytes);
        }

        [Fact]
        public void TryValidateTotpRejectsWrongLengthWithoutMatching()
        {
            using (Authenticator authenticator = Create(6))
            {
                Assert.False(authenticator.TryValidateTOTP("", out _));
                Assert.False(authenticator.TryValidateTOTP("12345", out _));
                Assert.False(authenticator.TryValidateTOTP("1234567", out _));
                Assert.False(authenticator.TryValidateTOTP(new string('0', 4096), out _));
            }
        }

        static Authenticator Create(int digits)
        {
            string secret = Base32.ToBase32String(Encoding.ASCII.GetBytes("12345678901234567890"), true);
            return new Authenticator(new AuthenticatorKeyUri("totp", "Example", "user", secret, digits: digits));
        }
    }
}
