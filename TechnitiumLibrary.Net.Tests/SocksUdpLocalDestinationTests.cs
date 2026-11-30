using System.Collections.Concurrent;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpLocalDestinationTests
    {
        [Fact]
        public void IsLocalDestinationBlocksLoopbackAndMetadataForUdpPolicy()
        {
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Loopback, 53)));
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse("169.254.169.254"), 80)));
            Assert.True(HttpProxyServer.IsLocalDestination(new DomainEndPoint("metadata.google.internal", 80)));
            Assert.False(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53)));
        }

        [Fact]
        public async Task RememberUdpDestinationAsyncSkipsLocalWhenBlocked()
        {
            ConcurrentDictionary<string, long> allowed = new ConcurrentDictionary<string, long>();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new IPEndPoint(IPAddress.Loopback, 53), resolveDomains: false, blockLocalDestinations: true);
            Assert.Empty(allowed);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53), resolveDomains: false, blockLocalDestinations: true);
            Assert.Single(allowed);
        }
    }
}
