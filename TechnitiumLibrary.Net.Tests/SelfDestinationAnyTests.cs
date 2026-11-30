using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SelfDestinationAnyTests
    {
        [Fact]
        public void UnspecifiedAddressTargetsAreSelf()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Any, 8080), proxy));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.IPv6Any, 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Any, 8081), proxy));
        }
    }
}
