using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpRelayPrivateHostTests
    {
        [Fact]
        public async Task ExplicitRelayMayUsePrivateLiteralWhenAllowed()
        {
            IPAddress address = await SmtpClientEx.ResolveAllowedMailExchangerAsync("127.0.0.1", allowPrivate: true);
            Assert.Equal(IPAddress.Loopback, address);
        }

        [Fact]
        public async Task MxPathStillRejectsPrivateLiteralByDefault()
        {
            await Assert.ThrowsAsync<System.Net.Mail.SmtpException>(() => SmtpClientEx.ResolveAllowedMailExchangerAsync("127.0.0.1", allowPrivate: false));
        }
    }
}
