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
    }
}
