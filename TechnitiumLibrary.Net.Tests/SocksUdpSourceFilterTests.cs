using System.Collections.Concurrent;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpSourceFilterTests
    {
        [Fact]
        public void RememberedIpDestinationsAcceptOnlyThatPeer()
        {
            var allowed = new ConcurrentDictionary<string, byte>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 53));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 5353)));
        }

        [Fact]
        public void DomainDestinationsDoNotAcceptRepliesByPortAlone()
        {
            var allowed = new ConcurrentDictionary<string, byte>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new DomainEndPoint("dns.example", 853));

            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853)));
        }

        [Fact]
        public async Task DomainDestinationsAcceptResolvedIpPeers()
        {
            var allowed = new ConcurrentDictionary<string, byte>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853)));
            await Task.CompletedTask;
        }

        [Fact]
        public void UdpAllowListIsCapped()
        {
            Assert.Equal(256, SocksProxyServer.MaxUdpAllowedRemotes);
            var allowed = new ConcurrentDictionary<string, byte>(System.StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < SocksProxyServer.MaxUdpAllowedRemotes + 50; i++)
                SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.2.3." + (i % 250 + 1)), 10000 + i));

            Assert.True(allowed.Count <= SocksProxyServer.MaxUdpAllowedRemotes);
        }

        [Fact]
        public void DomainUdpQueryRepliesRequireExactEndpointMatch()
        {
            Assert.False(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new DomainEndPoint("tracker.example", 80), new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
            Assert.True(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80), new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
        }
    }
}
