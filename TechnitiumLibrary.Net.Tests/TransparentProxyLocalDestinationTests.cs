using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TransparentProxyLocalDestinationTests
    {
        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("::1")]
        [InlineData("10.0.0.5")]
        [InlineData("169.254.169.254")]
        public async Task ChainedTunnelRefusesLocalDestinations(string address)
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (TransparentProxyServer proxy = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager, TransparentProxyServerMethod.Tunnel))
            {
                proxy.RemoteEndPoint = new IPEndPoint(IPAddress.Parse(address), 80);

                await AssertConnectionClosedAsync(proxy);
                Assert.Equal(0, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task ChainedTunnelRefusesLocalHostNames()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (TransparentProxyServer proxy = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager, TransparentProxyServerMethod.Tunnel))
            {
                proxy.RemoteEndPoint = new DomainEndPoint("localhost", 80);

                await AssertConnectionClosedAsync(proxy);
                Assert.Equal(0, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task ChainedTunnelAllowsPublicDestinations()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (TransparentProxyServer proxy = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager, TransparentProxyServerMethod.Tunnel))
            {
                proxy.RemoteEndPoint = new IPEndPoint(IPAddress.Parse("8.8.8.8"), 443);

                await AssertConnectionClosedAsync(proxy);
                Assert.Equal(1, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task ChainedTunnelAllowsLocalDestinationsWhenOptedIn()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (TransparentProxyServer proxy = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager, TransparentProxyServerMethod.Tunnel, allowLocalDestinations: true))
            {
                proxy.RemoteEndPoint = new IPEndPoint(IPAddress.Parse("10.0.0.5"), 80);

                await AssertConnectionClosedAsync(proxy);
                Assert.Equal(1, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task LocallyResolvingManagerKeepsLocalDestinationsAllowed()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager(resolvesLocally: true);

            using (TransparentProxyServer proxy = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager, TransparentProxyServerMethod.Tunnel))
            {
                proxy.RemoteEndPoint = new IPEndPoint(IPAddress.Parse("10.0.0.5"), 80);

                await AssertConnectionClosedAsync(proxy);
                Assert.Equal(1, manager.ConnectCount);
            }
        }

        // The session closes the client socket both when it refuses the destination and when the (stub) manager fails to connect; ConnectCount tells the two apart.
        static async Task AssertConnectionClosedAsync(TransparentProxyServer proxy)
        {
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            using (TcpClient client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, proxy.LocalEndPoint.Port, timeout.Token);

                byte[] buffer = new byte[1];
                int read;

                try
                {
                    read = await client.GetStream().ReadAsync(buffer, timeout.Token);
                }
                catch (System.IO.IOException)
                {
                    read = 0;
                }

                Assert.Equal(0, read);
            }
        }

        sealed class ChainedConnectionManager : IProxyServerConnectionManager
        {
            readonly bool _resolvesLocally;

            public int ConnectCount;

            public ChainedConnectionManager(bool resolvesLocally = false)
            {
                _resolvesLocally = resolvesLocally;
            }

            public bool ResolvesDestinationsLocally
            { get { return _resolvesLocally; } }

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                Interlocked.Increment(ref ConnectCount);
                throw new SocketException((int)SocketError.ConnectionRefused);
            }

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
            {
                throw new NotSupportedException();
            }

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
            {
                throw new NotSupportedException();
            }
        }
    }
}
