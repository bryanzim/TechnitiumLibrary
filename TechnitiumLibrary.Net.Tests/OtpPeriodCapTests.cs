using System;
using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class OtpPeriodCapTests
    {
        [Fact]
        public void PeriodMustStayWithinOneDay()
        {
            string secret = AuthenticatorKeyUri.Generate("Example", "user").Secret;
            Assert.Throws<ArgumentOutOfRangeException>(() => new AuthenticatorKeyUri("totp", "Example", "user", secret, period: 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => new AuthenticatorKeyUri("totp", "Example", "user", secret, period: 86401));
            AuthenticatorKeyUri uri = new AuthenticatorKeyUri("totp", "Example", "user", secret, period: 86400);
            Assert.Equal(86400, uri.Period);
        }
    }
}
