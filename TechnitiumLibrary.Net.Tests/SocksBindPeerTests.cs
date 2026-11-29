using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksBindPeerTests
    {
        [Fact]
        public void UnspecifiedExpectedAddressKeepsTheFirstPeer()
        {
            IPEndPoint accepted = new IPEndPoint(IPAddress.Parse("203.0.113.8"), 40000);

            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(accepted, null));
            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(accepted, new IPEndPoint(IPAddress.Any, 9)));
            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(IPAddress.Parse("2001:db8::1"), 40000), new IPEndPoint(IPAddress.IPv6Any, 9)));
            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(accepted, new IPEndPoint(IPAddress.Parse("::ffff:0.0.0.0"), 9)));
        }

        [Fact]
        public void MatchingAddressAcceptsAnyPortWhenExpectedPortIsZero()
        {
            IPEndPoint expected = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 0);

            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 40000), expected));
            Assert.False(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(IPAddress.Parse("203.0.113.6"), 40000), expected));
            Assert.False(DefaultProxyServerConnectionManager.MatchBindPeer(null, expected));
        }

        [Fact]
        public void PortMustMatchWhenItIsSpecified()
        {
            IPEndPoint expected = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 6881);

            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(expected.Address, 6881), expected));
            Assert.False(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(expected.Address, 6882), expected));
        }

        [Fact]
        public void IPv4MappedAddressesMatchTheEmbeddedAddress()
        {
            IPEndPoint expected = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 50);
            IPEndPoint mapped = new IPEndPoint(IPAddress.Parse("::ffff:203.0.113.5"), 50);

            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(mapped, expected));
            Assert.True(DefaultProxyServerConnectionManager.MatchBindPeer(expected, mapped));
            Assert.False(DefaultProxyServerConnectionManager.MatchBindPeer(new IPEndPoint(IPAddress.Parse("::ffff:203.0.113.5"), 51), expected));
        }

        [Fact]
        public void MatchesAnyExpectedBindPeerRequiresOneListedAddress()
        {
            IPEndPoint accepted = new IPEndPoint(IPAddress.Parse("203.0.113.8"), 40000);
            IPEndPoint[] peers = new IPEndPoint[]
            {
                new IPEndPoint(IPAddress.Parse("203.0.113.5"), 0),
                new IPEndPoint(IPAddress.Parse("203.0.113.8"), 0)
            };

            Assert.True(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(accepted, null));
            Assert.True(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(accepted, Array.Empty<IPEndPoint>()));
            Assert.True(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(accepted, peers));
            Assert.False(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(accepted, new IPEndPoint[] { new IPEndPoint(IPAddress.Parse("203.0.113.5"), 0) }));
        }

        [Fact]
        public async Task ResolveExpectedBindPeersKeepsDomainNamesFromMatchingAnyPeer()
        {
            IPEndPoint[] loopback = await DefaultProxyServerConnectionManager.ResolveExpectedBindPeersAsync(new DomainEndPoint("localhost", 9));

            Assert.NotEmpty(loopback);
            Assert.Contains(loopback, peer => IPAddress.IsLoopback(peer.Address));

            IPEndPoint[] unspecified = await DefaultProxyServerConnectionManager.ResolveExpectedBindPeersAsync(new IPEndPoint(IPAddress.Any, 9));
            Assert.Empty(unspecified);
        }

        [Fact]
        public async Task ResolveExpectedBindPeersKeepsEveryResolvedAddress()
        {
            IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync("localhost");
            IPEndPoint[] peers = await DefaultProxyServerConnectionManager.ResolveExpectedBindPeersAsync(new DomainEndPoint("localhost", 9));

            Assert.Equal(addresses.Length, peers.Length);
            foreach (IPAddress address in addresses)
                Assert.True(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(new IPEndPoint(address, 40000), new IPEndPoint[] { new IPEndPoint(address, 0) }));

            foreach (IPEndPoint peer in peers)
            {
                Assert.Equal(9, peer.Port);
                Assert.True(DefaultProxyServerConnectionManager.MatchesAnyExpectedBindPeer(new IPEndPoint(peer.Address, 9), peers));
            }
        }

        [Fact]
        public async Task ResolveExpectedBindPeersSkipsLocalDnsWhenDomainsAreNotResolvedLocally()
        {
            IPEndPoint[] peers = await DefaultProxyServerConnectionManager.ResolveExpectedBindPeersAsync(new DomainEndPoint("bind-peer.invalid", 9), resolveDomains: false);

            Assert.Empty(peers);
        }

        [Fact]
        public async Task ChainedBindHandlerDoesNotResolveDomainPeersLocally()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<Socket> serverAccept = listener.AcceptSocketAsync();

                Socket control = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await control.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);

                using (Socket server = await serverAccept)
                {
                    // second SOCKS reply: succeeded, IPv4 203.0.113.5:40000
                    await server.SendAsync(new byte[] { 5, 0, 0, 1, 203, 0, 113, 5, 0x9C, 0x40 });

                    using (SocksProxyBindHandler handler = new SocksProxyBindHandler(control, new IPEndPoint(IPAddress.Loopback, 0)))
                    {
                        // bind-peer.invalid never resolves; a local lookup would throw instead of deferring to the upstream proxy.
                        handler.SetExpectedRemoteEndPoint(new DomainEndPoint("bind-peer.invalid", 80));

                        using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                        using (Socket accepted = await handler.AcceptAsync(timeout.Token))
                        {
                            Assert.Same(control, accepted);
                            Assert.Equal(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 40000), handler.ProxyRemoteEndPoint);
                        }
                    }
                }
            }
        }

        [Fact]
        public async Task AcceptAsyncReturnsThePeerThatMatchesTheBindRequest()
        {
            using (IProxyServerBindHandler handler = BindHarness.Listen(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                IPEndPoint bound = (IPEndPoint)handler.ProxyLocalEndPoint;

                using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    IPEndPoint clientEndPoint = (IPEndPoint)client.LocalEndPoint;
                    handler.SetExpectedRemoteEndPoint(clientEndPoint);

                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
                    {
                        Task<Socket> accept = handler.AcceptAsync(timeout.Token);
                        await client.ConnectAsync(bound.Address, bound.Port);

                        using (Socket accepted = await accept)
                        {
                            Assert.Equal(clientEndPoint, accepted.RemoteEndPoint);
                        }
                    }
                }
            }
        }

        [Fact]
        public async Task AcceptAsyncClosesAPeerThatDoesNotMatchTheBindRequest()
        {
            using (IProxyServerBindHandler handler = BindHarness.Listen(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                IPEndPoint bound = (IPEndPoint)handler.ProxyLocalEndPoint;
                handler.SetExpectedRemoteEndPoint(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 0));

                using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    await client.ConnectAsync(bound.Address, bound.Port);

                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(500)))
                    {
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AcceptAsync(timeout.Token));
                    }

                    Assert.True(PeerWasClosed(client));
                }
            }
        }

        [Fact]
        public async Task AcceptAsyncKeepsTheFirstPeerWhenTheExpectedAddressIsUnspecified()
        {
            using (IProxyServerBindHandler handler = BindHarness.Listen(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                IPEndPoint bound = (IPEndPoint)handler.ProxyLocalEndPoint;
                handler.SetExpectedRemoteEndPoint(new IPEndPoint(IPAddress.Any, 9));

                using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
                {
                    Task<Socket> accept = handler.AcceptAsync(timeout.Token);
                    await client.ConnectAsync(bound.Address, bound.Port);

                    using (Socket accepted = await accept)
                    {
                        Assert.Equal(IPAddress.Loopback, ((IPEndPoint)accepted.RemoteEndPoint).Address);
                    }
                }
            }
        }

        static bool PeerWasClosed(Socket client)
        {
            try
            {
                client.ReceiveTimeout = 2000;
                return client.Receive(new byte[1]) == 0;
            }
            catch (SocketException)
            {
                return true;
            }
        }

        sealed class BindHarness : DefaultProxyServerConnectionManager
        {
            public static IProxyServerBindHandler Listen(IPEndPoint endpoint)
            {
                return new BindHandler(endpoint);
            }
        }
    }
}
