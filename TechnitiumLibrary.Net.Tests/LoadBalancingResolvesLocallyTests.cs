using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class LoadBalancingResolvesLocallyTests
    {
        private sealed class FakeManager : IProxyServerConnectionManager
        {
            private readonly bool _resolvesLocally;
            public readonly List<EndPoint> Connects = new List<EndPoint>();

            public FakeManager(bool resolvesLocally)
            {
                _resolvesLocally = resolvesLocally;
            }

            public bool ResolvesDestinationsLocally
            { get { return _resolvesLocally; } }

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                lock (Connects)
                    Connects.Add(remoteEP);

                return Task.FromResult(new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp));
            }

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family) => throw new System.NotSupportedException();

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new System.NotSupportedException();
        }

        private static LoadBalancingProxyServerConnectionManager Create(IReadOnlyList<IProxyServerConnectionManager> v4, IReadOnlyList<IProxyServerConnectionManager> v6)
        {
            return new LoadBalancingProxyServerConnectionManager(v4, v6, new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) });
        }

        [Fact]
        public void ResolvesLocallyOnlyWhenEveryChildDoes()
        {
            using var allLocal = Create(new[] { new FakeManager(true) }, new[] { new FakeManager(true) });
            using var mixed = Create(new[] { new FakeManager(true) }, new[] { new FakeManager(false) });
            using var allRemote = Create(new[] { new FakeManager(false) }, new IProxyServerConnectionManager[0]);

            Assert.True(allLocal.ResolvesDestinationsLocally);
            Assert.False(((IProxyServerConnectionManager)mixed).ResolvesDestinationsLocally);
            Assert.False(((IProxyServerConnectionManager)allRemote).ResolvesDestinationsLocally);
        }

        [Fact]
        public async Task DomainEndPointIsPassedThroughUnresolvedWhenAChildResolvesRemotely()
        {
            FakeManager remote = new FakeManager(false);
            using var lb = Create(new[] { remote }, new IProxyServerConnectionManager[0]);

            // ".invalid" can never resolve locally, so any local lookup would throw instead of reaching the manager.
            DomainEndPoint destination = new DomainEndPoint("hidden.invalid", 443);

            using Socket socket = await lb.ConnectAsync(destination);

            lock (remote.Connects)
                Assert.Contains(remote.Connects, ep => ReferenceEquals(ep, destination));
        }

        private static LoadBalancingProxyServerConnectionManager CreateMixed(FakeManager first, FakeManager second, params string[] resolved)
        {
            // redundancyOnly makes the IPv4 child (first) the deterministic pick
            LoadBalancingProxyServerConnectionManager lb = new LoadBalancingProxyServerConnectionManager(
                new IProxyServerConnectionManager[] { first },
                new IProxyServerConnectionManager[] { second },
                new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) },
                redundancyOnly: true);

            IPAddress[] addresses = System.Array.ConvertAll(resolved, IPAddress.Parse);
            lb.ResolveHostAsync = (host, ct) => Task.FromResult(addresses);

            return lb;
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.1.2.3")]
        [InlineData("169.254.169.254")]
        [InlineData("192.168.0.1")]
        public async Task LocalChildInMixedSetRefusesDomainResolvingToLocalAddress(string address)
        {
            FakeManager local = new FakeManager(true);
            FakeManager remote = new FakeManager(false);
            using var lb = CreateMixed(local, remote, address);

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("rebind.example.com", 443)));

            lock (local.Connects)
                Assert.Empty(local.Connects);
            lock (remote.Connects)
                Assert.Empty(remote.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetRefusesWhenAnyAnswerIsLocal()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34", "127.0.0.1");

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("mixed.example.com", 443)));

            lock (local.Connects)
                Assert.Empty(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetRefusesLocalHostNamesWithoutResolving()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            bool resolved = false;
            lb.ResolveHostAsync = (host, ct) => { resolved = true; return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }); };

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("localhost", 443)));

            Assert.False(resolved);
            lock (local.Connects)
                Assert.Empty(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetConnectsToValidatedPublicAddress()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");

            using Socket socket = await lb.ConnectAsync(new DomainEndPoint("public.example.com", 443));

            lock (local.Connects)
            {
                IPEndPoint ep = Assert.IsType<IPEndPoint>(Assert.Single(local.Connects));
                Assert.Equal(IPAddress.Parse("93.184.216.34"), ep.Address);
                Assert.Equal(443, ep.Port);
            }
        }

        [Fact]
        public async Task RemoteChildInMixedSetStillReceivesUnresolvedDomain()
        {
            FakeManager remote = new FakeManager(false);
            using var lb = CreateMixed(remote, new FakeManager(true), "127.0.0.1");
            bool resolved = false;
            lb.ResolveHostAsync = (host, ct) => { resolved = true; return Task.FromResult(new[] { IPAddress.Loopback }); };

            DomainEndPoint destination = new DomainEndPoint("hidden.invalid", 443);

            using Socket socket = await lb.ConnectAsync(destination);

            Assert.False(resolved);
            lock (remote.Connects)
                Assert.Contains(remote.Connects, ep => ReferenceEquals(ep, destination));
        }
    }
}
