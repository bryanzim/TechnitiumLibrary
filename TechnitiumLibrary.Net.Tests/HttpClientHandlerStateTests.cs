using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Http.Client;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpClientHandlerStateTests
    {
        sealed class NullDnsClient : IDnsClient
        {
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                throw new System.NotSupportedException();
            }
        }

        [Fact]
        public void TheDefaultDnsClientIsCreatedOnceAndShared()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();

            IDnsClient first = handler.GetResolverState(true).DnsClient;
            IDnsClient second = handler.GetResolverState(true).DnsClient;

            Assert.NotNull(first);
            Assert.Same(first, second);
            Assert.Same(first, handler.DnsClient);
        }

        [Fact]
        public void ConcurrentFirstLookupsShareOneDefaultDnsClient()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            using ManualResetEventSlim start = new ManualResetEventSlim(false);

            Task<IDnsClient?>[] tasks = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
            {
                start.Wait();
                return handler.GetResolverState(true).DnsClient;
            })).ToArray();

            start.Set();
            Task.WaitAll(tasks);

            IDnsClient? first = tasks[0].Result;
            Assert.NotNull(first);
            Assert.All(tasks, task => Assert.Same(first, task.Result));
        }

        [Fact]
        public void ChangingTheProxyDropsTheDefaultDnsClient()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            DnsClient before = Assert.IsType<DnsClient>(handler.GetResolverState(true).DnsClient);
            Assert.Null(before.Proxy);

            NetProxy proxy = NetProxy.CreateHttpProxy("127.0.0.1", 8080);
            handler.Proxy = proxy;

            DnsClient after = Assert.IsType<DnsClient>(handler.GetResolverState(true).DnsClient);
            Assert.NotSame(before, after);
            Assert.Same(proxy, after.Proxy);
        }

        [Fact]
        public void ChangingTheNetworkTypeDropsTheDefaultDnsClient()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            handler.NetworkType = HttpClientNetworkType.IPv4Only;

            DnsClient before = Assert.IsType<DnsClient>(handler.GetResolverState(true).DnsClient);
            handler.NetworkType = HttpClientNetworkType.PreferIPv6;

            HttpClientNetworkHandler.ResolverState state = handler.GetResolverState(true);
            Assert.Equal(HttpClientNetworkType.PreferIPv6, state.NetworkType);
            Assert.NotSame(before, state.DnsClient);
        }

        [Fact]
        public void ACallerSuppliedDnsClientSurvivesProxyAndNetworkTypeChanges()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            NullDnsClient custom = new NullDnsClient();
            handler.DnsClient = custom;

            handler.Proxy = NetProxy.CreateHttpProxy("127.0.0.1", 8080);
            handler.NetworkType = HttpClientNetworkType.IPv6Only;

            Assert.Same(custom, handler.GetResolverState(true).DnsClient);
            Assert.Same(custom, handler.DnsClient);
        }

        [Fact]
        public void ClearingACallerSuppliedDnsClientFallsBackToAFreshDefault()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            handler.DnsClient = new NullDnsClient();
            handler.DnsClient = null;

            Assert.IsType<DnsClient>(handler.GetResolverState(true).DnsClient);
        }

        [Fact]
        public void TheStateSnapshotCarriesTheCurrentSettingsWithoutCreatingAClient()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            handler.NetworkType = HttpClientNetworkType.IPv6Only;
            handler.EnableDANE = true;

            HttpClientNetworkHandler.ResolverState state = handler.GetResolverState(false);

            Assert.Equal(HttpClientNetworkType.IPv6Only, state.NetworkType);
            Assert.True(state.EnableDane);
            Assert.Null(state.DnsClient);
        }

        [Fact]
        public async Task IpLiteralsAreResolvedWithoutCreatingADnsClient()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();

            HttpClientNetworkHandler.DnsResolutionResult result = await handler.ResolveAddressesAsync("192.0.2.1", 80, CancellationToken.None);

            Assert.Equal(IPAddress.Parse("192.0.2.1"), Assert.Single(result.Addresses));
            Assert.Null(handler.GetResolverState(false).DnsClient);
        }
    }
}
