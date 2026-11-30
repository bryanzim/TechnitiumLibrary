using System.Net;
using System.Net.Mail;
using TechnitiumLibrary.Net.Mail;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpProxyMxDnsTests
    {
        [Fact]
        public void ProxySkipsLocalResolveForHostnames()
        {
            using SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));

            Assert.False(SmtpClientEx.ShouldResolveMailExchangerLocally(proxy, "mx.example.com"));
            Assert.True(SmtpClientEx.ShouldResolveMailExchangerLocally(proxy, "8.8.8.8"));
            Assert.True(SmtpClientEx.ShouldResolveMailExchangerLocally(null, "mx.example.com"));
        }

        [Fact]
        public void ProxyStillRejectsLocalhostHostnamesWithoutDns()
        {
            Assert.Throws<SmtpException>(() =>
                SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve("localhost", allowPrivate: false));

            SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve("mx.example.com", allowPrivate: false);
        }
    }
}
