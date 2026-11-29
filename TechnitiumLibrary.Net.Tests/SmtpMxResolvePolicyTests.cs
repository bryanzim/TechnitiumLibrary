using System.Net;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpMxResolvePolicyTests
    {
        [Fact]
        public void PrivateResolvedAddressesAreRejected()
        {
            Assert.False(SmtpClientEx.AreMailExchangerAddressesAllowed(new[] { IPAddress.Loopback }));
            Assert.False(SmtpClientEx.AreMailExchangerAddressesAllowed(new[] { IPAddress.Parse("10.0.0.1") }));
            Assert.False(SmtpClientEx.AreMailExchangerAddressesAllowed(new[] { IPAddress.Parse("203.0.113.9") }));
            Assert.False(SmtpClientEx.AreMailExchangerAddressesAllowed(new IPAddress[] { IPAddress.Parse("8.8.8.8"), IPAddress.Parse("127.0.0.1") }));
        }

        [Fact]
        public void PublicResolvedAddressesAreAllowed()
        {
            Assert.True(SmtpClientEx.AreMailExchangerAddressesAllowed(new[] { IPAddress.Parse("8.8.8.8") }));
            Assert.True(SmtpClientEx.AreMailExchangerAddressesAllowed(new[] { IPAddress.Parse("2001:4860:4860::8888") }));
        }
    }
}
