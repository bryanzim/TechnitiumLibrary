using System.Net;
using System.Net.Mail;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpResolveOnceTests
    {
        [Fact]
        public async Task ResolveAllowedReturnsLiteralWithoutDns()
        {
            IPAddress address = await SmtpClientEx.ResolveAllowedMailExchangerAsync("8.8.8.8", allowPrivate: false);
            Assert.Equal(IPAddress.Parse("8.8.8.8"), address);
        }

        [Fact]
        public async Task ResolveAllowedRejectsPrivateLiteral()
        {
            await Assert.ThrowsAsync<SmtpException>(() => SmtpClientEx.ResolveAllowedMailExchangerAsync("127.0.0.1", allowPrivate: false));
        }
    }
}
