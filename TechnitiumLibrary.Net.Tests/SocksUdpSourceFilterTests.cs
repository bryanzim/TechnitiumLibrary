using System.Collections.Concurrent;
using System.Net;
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
            SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("203.0.113.5"), 53));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("203.0.113.5"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("198.51.100.9"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("203.0.113.5"), 5353)));
        }

        [Fact]
        public void DomainDestinationsAcceptRepliesOnTheSamePort()
        {
            var allowed = new ConcurrentDictionary<string, byte>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new DomainEndPoint("dns.example", 853));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 53)));
        }

        [Fact]
        public void DomainUdpQueryRepliesRequireMatchingPort()
        {
            Assert.True(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new DomainEndPoint("tracker.example", 80), new IPEndPoint(IPAddress.Parse("203.0.113.1"), 80)));
            Assert.False(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new DomainEndPoint("tracker.example", 80), new IPEndPoint(IPAddress.Parse("203.0.113.1"), 81)));
            Assert.True(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new IPEndPoint(IPAddress.Parse("203.0.113.1"), 80), new IPEndPoint(IPAddress.Parse("203.0.113.1"), 80)));
        }
    }
}
