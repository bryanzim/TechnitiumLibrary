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

            public readonly List<FakeUdpHandler> UdpHandlers = new List<FakeUdpHandler>();

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
            {
                FakeUdpHandler handler = new FakeUdpHandler();

                lock (UdpHandlers)
                    UdpHandlers.Add(handler);

                return Task.FromResult<IProxyServerUdpAssociateHandler>(handler);
            }
        }

        private sealed class FakeUdpHandler : IProxyServerUdpAssociateHandler
        {
            public readonly List<EndPoint> Sends = new List<EndPoint>();
            public bool Disposed;

            public Task<int> SendToAsync(System.ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                lock (Sends)
                    Sends.Add(remoteEP);

                return Task.FromResult(buffer.Count);
            }

            public Task<SocketReceiveFromResult> ReceiveFromAsync(System.ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
            {
                return Task.FromResult(new SocketReceiveFromResult { ReceivedBytes = 3, RemoteEndPoint = new IPEndPoint(IPAddress.Parse("93.184.216.34"), 53) });
            }

            public void Dispose()
            {
                Disposed = true;
            }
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

        private static readonly byte[] Datagram = new byte[] { 1, 2, 3 };

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.1.2.3")]
        [InlineData("169.254.169.254")]
        [InlineData("192.168.0.1")]
        public async Task LocalChildUdpInMixedSetRefusesDomainResolvingToLocalAddress(string address)
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), address);

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => handler.SendToAsync(Datagram, new DomainEndPoint("rebind.example.com", 53)));
            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);

            lock (local.UdpHandlers)
                lock (local.UdpHandlers[0].Sends)
                    Assert.Empty(local.UdpHandlers[0].Sends);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetRefusesWhenAnyAnswerIsLocal()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34", "169.254.169.254");

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            await Assert.ThrowsAsync<SocketException>(() => handler.SendToAsync(Datagram, new DomainEndPoint("mixed.example.com", 53)));

            lock (local.UdpHandlers[0].Sends)
                Assert.Empty(local.UdpHandlers[0].Sends);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetRefusesLocalHostNamesWithoutResolving()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            bool resolved = false;
            lb.ResolveHostAsync = (host, ct) => { resolved = true; return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }); };

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            await Assert.ThrowsAsync<SocketException>(() => handler.SendToAsync(Datagram, new DomainEndPoint("localhost", 53)));

            Assert.False(resolved);
            lock (local.UdpHandlers[0].Sends)
                Assert.Empty(local.UdpHandlers[0].Sends);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetSendsToValidatedPublicAddress()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            Assert.True(handler.ResolvesDomainDestinationsLocally);

            await handler.SendToAsync(Datagram, new DomainEndPoint("public.example.com", 53));

            FakeUdpHandler inner = local.UdpHandlers[0];
            lock (inner.Sends)
            {
                IPEndPoint ep = Assert.IsType<IPEndPoint>(Assert.Single(inner.Sends));
                Assert.Equal(IPAddress.Parse("93.184.216.34"), ep.Address);
                Assert.Equal(53, ep.Port);
            }

            SocketReceiveFromResult received = await handler.ReceiveFromAsync(new byte[16]);
            Assert.Equal(3, received.ReceivedBytes);

            handler.Dispose();
            Assert.True(inner.Disposed);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetCachesResolvedDestinations()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            int resolves = 0;
            lb.ResolveHostAsync = (host, ct) =>
            {
                resolves++;
                return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") });
            };

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));
            DomainEndPoint destination = new DomainEndPoint("cached.example.com", 53);

            await handler.SendToAsync(Datagram, destination);
            await handler.SendToAsync(Datagram, destination);

            Assert.Equal(1, resolves);
            lock (local.UdpHandlers[0].Sends)
                Assert.Equal(2, local.UdpHandlers[0].Sends.Count);
        }

        [Fact]
        public async Task RemoteChildUdpInMixedSetStillReceivesUnresolvedDomain()
        {
            FakeManager remote = new FakeManager(false);
            using var lb = CreateMixed(remote, new FakeManager(true), "127.0.0.1");
            bool resolved = false;
            lb.ResolveHostAsync = (host, ct) => { resolved = true; return Task.FromResult(new[] { IPAddress.Loopback }); };

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            DomainEndPoint destination = new DomainEndPoint("hidden.invalid", 53);
            await handler.SendToAsync(Datagram, destination);

            Assert.False(resolved);
            lock (remote.UdpHandlers[0].Sends)
                Assert.Contains(remote.UdpHandlers[0].Sends, ep => ReferenceEquals(ep, destination));
        }

        [Fact]
        public async Task AllLocalSetDoesNotWrapUdpHandler()
        {
            FakeManager local = new FakeManager(true);
            using var lb = Create(new[] { local }, new[] { new FakeManager(true) });

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            Assert.IsType<FakeUdpHandler>(handler);
        }

        [Fact]
        public async Task LocalChildInMixedSetRefusesDomainResolvingToAnInterfaceAddressOfThisHost()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            IPAddress owned = IPAddress.Parse("93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(owned);

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("self.example.com", 8080)));

            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);
            lock (local.Connects)
                Assert.Empty(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetRefusesWhenAnyAnswerIsAnInterfaceAddressOfThisHost()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34", "198.51.100.7");
            lb.IsLocalInterfaceAddress = address => address.Equals(IPAddress.Parse("198.51.100.7"));

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("mixed-self.example.com", 443)));

            lock (local.Connects)
                Assert.Empty(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetStillConnectsWhenNoAnswerIsAnInterfaceAddress()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => false;

            using Socket socket = await lb.ConnectAsync(new DomainEndPoint("public.example.com", 443));

            lock (local.Connects)
                Assert.Single(local.Connects);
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

        private static readonly IPAddress OwnPublicAddress = IPAddress.Parse("198.51.100.7");

        [Fact]
        public async Task LocalChildInMixedSetRefusesPublicIpLiteralOwnedByThisHost()
        {
            FakeManager local = new FakeManager(true);
            FakeManager remote = new FakeManager(false);
            using var lb = CreateMixed(local, remote, "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new IPEndPoint(OwnPublicAddress, 8080)));

            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);
            lock (local.Connects)
                Assert.Empty(local.Connects);
            lock (remote.Connects)
                Assert.Empty(remote.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetRefusesLoopbackIpLiteralWithDefaultSelfCheck()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 80)));

            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);
            lock (local.Connects)
                Assert.Empty(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetConnectsToPublicIpLiteralNotOwnedByThisHost()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            IPEndPoint destination = new IPEndPoint(IPAddress.Parse("93.184.216.34"), 443);
            using Socket socket = await lb.ConnectAsync(destination);

            lock (local.Connects)
                Assert.Same(destination, Assert.Single(local.Connects));
        }

        [Fact]
        public void MixedSetStillLeavesPrivateIpLiteralsToTheCallerFilter()
        {
            using var lb = CreateMixed(new FakeManager(true), new FakeManager(false), "93.184.216.34");

            // The proxy servers refuse private literals before the manager is reached whenever the manager does not resolve locally (mixed set).
            Assert.True(HttpProxyServer.ShouldBlockLocalDestinations(lb, allowLocalDestinations: false));
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse("10.1.2.3"), 80)));
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse("192.168.0.1"), 80)));
        }

        [Fact]
        public async Task RemoteChildInMixedSetIsNotSubjectToInterfaceCheck()
        {
            FakeManager remote = new FakeManager(false);
            using var lb = CreateMixed(remote, new FakeManager(true), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => true;

            IPEndPoint destination = new IPEndPoint(OwnPublicAddress, 443);
            using Socket socket = await lb.ConnectAsync(destination);

            lock (remote.Connects)
                Assert.Same(destination, Assert.Single(remote.Connects));
        }

        [Fact]
        public async Task AllLocalSetDoesNotApplyInterfaceCheckToIpLiteral()
        {
            FakeManager local = new FakeManager(true);
            using var lb = Create(new[] { local }, new[] { new FakeManager(true) });
            lb.IsLocalInterfaceAddress = address => true;

            using Socket socket = await lb.ConnectAsync(new IPEndPoint(OwnPublicAddress, 443));

            lock (local.Connects)
                Assert.Single(local.Connects);
        }

        [Fact]
        public async Task LocalChildInMixedSetStillResolvesDomainEndPointAfterIpLiteralCheck()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            using Socket socket = await lb.ConnectAsync(new DomainEndPoint("public.example.com", 443));

            lock (local.Connects)
            {
                IPEndPoint ep = Assert.IsType<IPEndPoint>(Assert.Single(local.Connects));
                Assert.Equal(IPAddress.Parse("93.184.216.34"), ep.Address);
            }
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetRefusesPublicIpLiteralOwnedByThisHost()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => handler.SendToAsync(Datagram, new IPEndPoint(OwnPublicAddress, 53)));

            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);
            lock (local.UdpHandlers[0].Sends)
                Assert.Empty(local.UdpHandlers[0].Sends);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetRefusesLoopbackIpLiteralWithDefaultSelfCheck()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => handler.SendToAsync(Datagram, new IPEndPoint(IPAddress.Loopback, 53)));

            Assert.Equal(SocketError.AccessDenied, ex.SocketErrorCode);
            lock (local.UdpHandlers[0].Sends)
                Assert.Empty(local.UdpHandlers[0].Sends);
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetSendsToPublicIpLiteralNotOwnedByThisHost()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            IPEndPoint destination = new IPEndPoint(IPAddress.Parse("93.184.216.34"), 53);
            await handler.SendToAsync(Datagram, destination);

            lock (local.UdpHandlers[0].Sends)
                Assert.Same(destination, Assert.Single(local.UdpHandlers[0].Sends));
        }

        [Fact]
        public async Task LocalChildUdpInMixedSetStillResolvesDomainEndPointAfterIpLiteralCheck()
        {
            FakeManager local = new FakeManager(true);
            using var lb = CreateMixed(local, new FakeManager(false), "93.184.216.34");
            lb.IsLocalInterfaceAddress = address => address.Equals(OwnPublicAddress);

            using IProxyServerUdpAssociateHandler handler = await lb.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Any, 0));

            await handler.SendToAsync(Datagram, new DomainEndPoint("public.example.com", 53));

            lock (local.UdpHandlers[0].Sends)
            {
                IPEndPoint ep = Assert.IsType<IPEndPoint>(Assert.Single(local.UdpHandlers[0].Sends));
                Assert.Equal(IPAddress.Parse("93.184.216.34"), ep.Address);
            }
        }
    }
}
