using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpDomainReplyPinTests
    {
        static ConcurrentDictionary<string, long> NewAllowed() => new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        static IPEndPoint Ep(string ip, int port) => new IPEndPoint(IPAddress.Parse(ip), port);

        [Fact]
        public async Task FirstReplyIpIsPinnedForARemotelyResolvedDomainDestination()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();
            ConcurrentDictionary<string, IPEndPoint> pins = new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.Single(allowed); //chained: only the domain key, no local resolution
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853))); //without pinning the resolved IP is dropped

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), pins));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), pins));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("::ffff:1.1.1.9", 853), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("2.2.2.2", 853), pins)); //a different host cannot take over the destination
            Assert.Equal(IPAddress.Parse("1.1.1.9"), pins["dns.example:853"].Address);
        }

        [Fact]
        public async Task TwoDomainsOnTheSamePortGetIndependentPins()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();
            ConcurrentDictionary<string, IPEndPoint> pins = new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("a.example", 53), resolveDomains: false);
            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("b.example", 53), resolveDomains: false);

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.1", 53), pins));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("8.8.8.8", 53), pins));
            Assert.Equal(2, pins.Count);
            Assert.Contains(pins.Values, ep => ep.Address.Equals(IPAddress.Parse("1.1.1.1")));
            Assert.Contains(pins.Values, ep => ep.Address.Equals(IPAddress.Parse("8.8.8.8")));
            Assert.NotEqual(pins["a.example:53"].Address, pins["b.example:53"].Address);
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("9.9.9.9", 53), pins));
        }

        [Fact]
        public async Task ARepliesPortWithoutARecordedDomainIsNotPinned()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();
            ConcurrentDictionary<string, IPEndPoint> pins = new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 5353), pins));
            Assert.Empty(pins);
        }

        [Fact]
        public async Task AnIpDestinationPortDoesNotEnableDomainPinning()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();
            ConcurrentDictionary<string, IPEndPoint> pins = new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, Ep("1.1.1.5", 53), resolveDomains: false);

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.5", 53), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 53), pins));
            Assert.Empty(pins);
        }

        [Fact]
        public async Task LocallyResolvedDomainsKeepExactMatchingAndNeverPin()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: true, resolver: (host, token) => Task.FromResult(new[] { IPAddress.Parse("1.1.1.9") }));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), null));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("2.2.2.2", 853), null));
        }

        [Fact]
        public async Task DomainSourcesStillMatchTheirRecordedKey()
        {
            ConcurrentDictionary<string, long> allowed = NewAllowed();
            ConcurrentDictionary<string, IPEndPoint> pins = new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new DomainEndPoint("DNS.example", 853), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new DomainEndPoint("evil.example", 853), pins));
        }
    }
}
