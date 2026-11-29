using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyResolveLocallyTests
    {
        [Fact]
        public void NetProxyDoesNotResolveDestinationsLocally()
        {
            using SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));

            Assert.False(((IProxyServerConnectionManager)proxy).ResolvesDestinationsLocally);
            Assert.True(((IProxyServerConnectionManager)new DefaultProxyServerConnectionManager()).ResolvesDestinationsLocally);
        }

        [Fact]
        public async Task ChainedManagerKeepsDomainEndPointUnresolved()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);
            DomainEndPoint destination = new DomainEndPoint("tracker.example", 443);

            EndPoint resolved = await HttpProxyServer.ResolveDestinationNotSelfAsync(destination, proxy, resolveHostnames: false);

            Assert.Same(destination, resolved);
        }

        [Fact]
        public async Task ChainedManagerStillRejectsLocalhostNames()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            await Assert.ThrowsAsync<HttpProxyServerException>(() =>
                HttpProxyServer.ResolveDestinationNotSelfAsync(new DomainEndPoint("localhost", 8080), proxy, resolveHostnames: false));
        }

        [Fact]
        public async Task ChainedManagerStillRejectsSelfIp()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            await Assert.ThrowsAsync<HttpProxyServerException>(() =>
                HttpProxyServer.ResolveDestinationNotSelfAsync(new IPEndPoint(IPAddress.Loopback, 8080), proxy, resolveHostnames: false));
        }
    }
}
