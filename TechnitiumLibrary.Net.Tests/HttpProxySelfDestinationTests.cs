using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxySelfDestinationTests
    {
        [Fact]
        public void MatchingAddressAndPortIsSelf()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8081), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 8080), proxy));
        }

        [Fact]
        public void ListenerOnAnyRejectsLocalAddressesOnTheSamePort()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Any, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 9), proxy));
        }
    }
}
