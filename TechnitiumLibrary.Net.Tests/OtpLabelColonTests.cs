using System;
using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class OtpLabelColonTests
    {
        [Fact]
        public void EncodedColonInIssuerIsPreservedWhenParsing()
        {
            string secret = AuthenticatorKeyUri.Generate("Example", "user").Secret;
            AuthenticatorKeyUri uri = new AuthenticatorKeyUri("totp", "Evil:Corp", "alice", secret);
            AuthenticatorKeyUri parsed = AuthenticatorKeyUri.Parse(uri.ToString());
            Assert.Equal("Evil:Corp", parsed.Issuer);
            Assert.Equal("alice", parsed.AccountName);
        }

        [Fact]
        public void LiteralColonSeparatorIsNotConfusedWithEncodedColon()
        {
            string secret = AuthenticatorKeyUri.Generate("Example", "user").Secret;
            // Escaped path: Evil%3ACorp:alice — first literal ':' separates issuer from account.
            AuthenticatorKeyUri parsed = AuthenticatorKeyUri.Parse("otpauth://totp/Evil%3ACorp:alice?secret=" + Uri.EscapeDataString(secret) + "&issuer=" + Uri.EscapeDataString("Evil:Corp"));
            Assert.Equal("Evil:Corp", parsed.Issuer);
            Assert.Equal("alice", parsed.AccountName);
        }
    }
}
