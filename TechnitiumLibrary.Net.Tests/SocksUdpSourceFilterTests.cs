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
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 53));

            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 53)));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.5"), 5353)));
        }

        [Fact]
        public void DomainDestinationsDoNotAcceptRepliesByPortAlone()
        {
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new DomainEndPoint("dns.example", 853));

            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853)));
        }

        [Fact]
        public async Task DomainDestinationsAcceptResolvedIpPeers()
        {
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853));
            Assert.True(SocksProxyServer.IsAllowedUdpSource(allowed, new IPEndPoint(IPAddress.Parse("1.1.1.9"), 853)));
            await Task.CompletedTask;
        }

        [Fact]
        public async Task DomainDestinationIsResolvedOnlyOnFirstSight()
        {
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            DomainEndPoint destination = new DomainEndPoint("localhost", 5300);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, destination);
            Assert.True(allowed.Count > 1); //domain key plus resolved IP keys

            allowed.Clear();
            allowed["localhost:5300"] = 0;

            //already seen: no further lookup, so no resolved IP is added back
            await SocksProxyServer.RememberUdpDestinationAsync(allowed, destination);
            Assert.Single(allowed);
        }

        [Fact]
        public async Task DomainDestinationIsNotResolvedLocallyWhenManagerResolvesRemotely()
        {
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("localhost", 5300), resolveDomains: false);

            Assert.Single(allowed);
            Assert.True(allowed.ContainsKey("localhost:5300"));
        }

        [Fact]
        public async Task DomainDestinationRejectedByCapIsNotResolved()
        {
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < SocksProxyServer.MaxUdpAllowedRemotes; i++)
                allowed["10.0.0.1:" + (10000 + i)] = 0;

            await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("localhost", 5300));

            Assert.Equal(SocksProxyServer.MaxUdpAllowedRemotes, allowed.Count);
            Assert.False(allowed.ContainsKey("localhost:5300"));
        }

        [Fact]
        public void UdpAllowListIsCapped()
        {
            Assert.Equal(256, SocksProxyServer.MaxUdpAllowedRemotes);
            var allowed = new ConcurrentDictionary<string, long>(System.StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < SocksProxyServer.MaxUdpAllowedRemotes + 50; i++)
                SocksProxyServer.RememberUdpDestination(allowed, new IPEndPoint(IPAddress.Parse("1.2.3." + (i % 250 + 1)), 10000 + i));

            Assert.True(allowed.Count <= SocksProxyServer.MaxUdpAllowedRemotes);
        }

        [Fact]
        public void DomainReplySourcePinsFirstIpAndRejectsOthers()
        {
            DomainEndPoint expected = new DomainEndPoint("tracker.example", 80);
            IPEndPoint? pinned = null;

            Assert.False(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 81))); //wrong port
            Assert.Null(pinned);

            Assert.True(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
            Assert.NotNull(pinned);

            Assert.True(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
            Assert.True(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("::ffff:1.1.1.1"), 80)));
            Assert.False(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("2.2.2.2"), 80)));
            Assert.False(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new DomainEndPoint("tracker.example", 80)));
        }

        [Fact]
        public void IpDestinationReplySourceStillRequiresExactMatch()
        {
            IPEndPoint? pinned = null;
            IPEndPoint expected = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80);

            Assert.True(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
            Assert.False(SocksProxyUdpAssociateHandler.TryPinDomainReplySource(ref pinned, expected, new IPEndPoint(IPAddress.Parse("2.2.2.2"), 80)));
            Assert.Null(pinned);
        }

        [Fact]
        public void DomainUdpQueryRepliesRequireExactEndpointMatch()
        {
            Assert.False(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new DomainEndPoint("tracker.example", 80), new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
            Assert.True(SocksProxyUdpAssociateHandler.IsAcceptableUdpReplySource(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80), new IPEndPoint(IPAddress.Parse("1.1.1.1"), 80)));
        }
    }
}
