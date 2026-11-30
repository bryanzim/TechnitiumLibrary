using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpAllowListCapTests
    {
        static ConcurrentDictionary<string, long> FullAllowList(int free = 0)
        {
            var allowed = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < SocksProxyServer.MaxUdpAllowedRemotes - free; i++)
                allowed["10.0.0.1:" + (10000 + i)] = 0;

            return allowed;
        }

        [Fact]
        public async Task DomainDestinationAtTheCapReturnsFalseWithoutALookup()
        {
            var allowed = FullAllowList();
            int lookups = 0;

            bool result = await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("new.example", 53), resolver: delegate (string host, CancellationToken ct)
            {
                Interlocked.Increment(ref lookups);
                return Task.FromResult(new[] { IPAddress.Parse("8.8.8.8") });
            });

            Assert.False(result);
            Assert.Equal(0, lookups);
            Assert.Equal(SocksProxyServer.MaxUdpAllowedRemotes, allowed.Count);
            Assert.False(allowed.ContainsKey("new.example:53"));
        }

        [Fact]
        public async Task KnownDomainAtTheCapIsStillAllowedWithoutALookup()
        {
            var allowed = FullAllowList(free: 1);
            allowed["known.example:53"] = 0;
            int lookups = 0;

            bool result = await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("known.example", 53), resolver: delegate (string host, CancellationToken ct)
            {
                Interlocked.Increment(ref lookups);
                return Task.FromResult(new[] { IPAddress.Parse("8.8.8.8") });
            });

            Assert.True(result);
            Assert.Equal(0, lookups);
        }

        [Fact]
        public async Task DomainDestinationBelowTheCapIsResolvedOnceAndRecorded()
        {
            var allowed = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            int lookups = 0;

            Func<string, CancellationToken, Task<IPAddress[]>> resolver = delegate (string host, CancellationToken ct)
            {
                Interlocked.Increment(ref lookups);
                return Task.FromResult(new[] { IPAddress.Parse("8.8.8.8") });
            };

            Assert.True(await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("new.example", 53), resolver: resolver));
            Assert.True(await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("new.example", 53), resolver: resolver));

            Assert.Equal(1, lookups);
            Assert.True(allowed.ContainsKey("8.8.8.8:53"));
            Assert.True(allowed.ContainsKey("new.example:53"));
        }

        [Fact]
        public async Task DomainThatFillsTheCapMidResolutionStillReportsWhatWasRecorded()
        {
            var allowed = FullAllowList(free: 1);

            //one free slot: the first resolved address takes it, so the domain key itself cannot be recorded but the destination is usable
            bool result = await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("new.example", 53), resolver: (host, ct) => Task.FromResult(new[] { IPAddress.Parse("8.8.8.8"), IPAddress.Parse("8.8.4.4") }));

            Assert.True(result);
            Assert.Equal(SocksProxyServer.MaxUdpAllowedRemotes, allowed.Count);
            Assert.True(allowed.ContainsKey("8.8.8.8:53"));
            Assert.False(allowed.ContainsKey("8.8.4.4:53"));
        }

        [Fact]
        public async Task IpDestinationAtTheCapIsRejectedConsistently()
        {
            var allowed = FullAllowList();
            IPEndPoint destination = new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53);

            SocksProxyServer.RememberUdpDestination(allowed, destination);

            Assert.Equal(SocksProxyServer.MaxUdpAllowedRemotes, allowed.Count);
            Assert.False(await SocksProxyServer.RememberUdpDestinationAsync(allowed, destination));
            Assert.False(SocksProxyServer.IsAllowedUdpSource(allowed, destination));
        }

        [Fact]
        public async Task DomainDestinationWithoutLocalResolutionAtTheCapIsRejected()
        {
            var allowed = FullAllowList();

            Assert.False(await SocksProxyServer.RememberUdpDestinationAsync(allowed, new DomainEndPoint("new.example", 53), resolveDomains: false));
            Assert.Equal(SocksProxyServer.MaxUdpAllowedRemotes, allowed.Count);
        }
    }
}
