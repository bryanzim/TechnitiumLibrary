using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyScopedAddressSelfTests
    {
        [Fact]
        public void NormalizeComparableAddressStripsTheIPv6ScopeId()
        {
            IPAddress scoped = IPAddress.Parse("fe80::1%5");
            Assert.NotEqual(0L, scoped.ScopeId);

            IPAddress normalized = HttpProxyServer.NormalizeComparableAddress(scoped);

            Assert.Equal(0L, normalized.ScopeId);
            Assert.Equal(IPAddress.Parse("fe80::1"), normalized);
        }

        [Fact]
        public void NormalizeComparableAddressKeepsUnscopedAddressesAsIs()
        {
            IPAddress address = IPAddress.Parse("2001:db8::1");

            Assert.Same(address, HttpProxyServer.NormalizeComparableAddress(address));
            Assert.Equal(IPAddress.Parse("10.0.0.1"), HttpProxyServer.NormalizeComparableAddress(IPAddress.Parse("::ffff:10.0.0.1")));
        }

        [Fact]
        public void ScopedLoopbackIsSelfWhenTheListenerIsBoundToLoopback()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.IPv6Loopback, 8080);
            IPAddress scoped = new IPAddress(IPAddress.IPv6Loopback.GetAddressBytes(), 7);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(scoped, 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(scoped, 8081), proxy));
        }

        [Fact]
        public void ScopedListenerAddressStillMatchesAnUnscopedDestination()
        {
            IPAddress scopedListener = new IPAddress(IPAddress.IPv6Loopback.GetAddressBytes(), 7);
            IPEndPoint proxy = new IPEndPoint(scopedListener, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.IPv6Loopback, 8080), proxy));
        }
    }
}
