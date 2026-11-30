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
        static ConcurrentDictionary<string, byte> NewAllowed() => new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        static IPEndPoint Ep(string ip, int port) => new IPEndPoint(IPAddress.Parse(ip), port);

        [Fact]
        public async Task FirstReplyIpIsPinnedForARemotelyResolvedDomainPort()
        {
            ConcurrentDictionary<string, byte> allowed = NewAllowed();
            ConcurrentDictionary<int, IPEndPoint> pins = new ConcurrentDictionary<int, IPEndPoint>();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.Single(allowed); //chained: only the domain key, no local resolution
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853))); //without pinning the resolved IP is dropped

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), pins));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), pins));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("::ffff:1.1.1.9", 853), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("2.2.2.2", 853), pins)); //a different host cannot take over the port
            Assert.Equal(IPAddress.Parse("1.1.1.9"), pins[853].Address);
        }

        [Fact]
        public async Task ARepliesPortWithoutARecordedDomainIsNotPinned()
        {
            ConcurrentDictionary<string, byte> allowed = NewAllowed();
            ConcurrentDictionary<int, IPEndPoint> pins = new ConcurrentDictionary<int, IPEndPoint>();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 5353), pins));
            Assert.Empty(pins);
        }

        [Fact]
        public async Task AnIpDestinationPortDoesNotEnableDomainPinning()
        {
            ConcurrentDictionary<string, byte> allowed = NewAllowed();
            ConcurrentDictionary<int, IPEndPoint> pins = new ConcurrentDictionary<int, IPEndPoint>();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, Ep("1.1.1.5", 53), resolveDomains: false);

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.5", 53), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 53), pins));
            Assert.Empty(pins);
        }

        [Fact]
        public async Task LocallyResolvedDomainsKeepExactMatchingAndNeverPin()
        {
            ConcurrentDictionary<string, byte> allowed = NewAllowed();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: true, resolver: (host, token) => Task.FromResult(new[] { IPAddress.Parse("1.1.1.9") }));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("1.1.1.9", 853), null));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, Ep("2.2.2.2", 853), null));
        }

        [Fact]
        public async Task DomainSourcesStillMatchTheirRecordedKey()
        {
            ConcurrentDictionary<string, byte> allowed = NewAllowed();
            ConcurrentDictionary<int, IPEndPoint> pins = new ConcurrentDictionary<int, IPEndPoint>();

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("dns.example", 853), resolveDomains: false);

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new DomainEndPoint("DNS.example", 853), pins));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new DomainEndPoint("evil.example", 853), pins));
        }
    }
}
