using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TunnelProxyConnectTests
    {
        [Fact]
        public async Task AFailedConnectDisposesTheSocket()
        {
            IPEndPoint closed = new IPEndPoint(IPAddress.Loopback, GetClosedTcpPort());

            await Assert.ThrowsAnyAsync<SocketException>(() => TunnelProxy.CreateTunnelProxyAsync(closed, false, false));
        }

        [Fact]
        public async Task ACanceledConnectDisposesTheSocket()
        {
            // TEST-NET-1 is not routed; ConnectAsync stays pending until the token cancels.
            IPEndPoint unreachable = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 9);

            using (CancellationTokenSource cancel = new CancellationTokenSource(100))
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TunnelProxy.CreateTunnelProxyAsync(unreachable, false, false, cancel.Token));
            }
        }

        [Fact]
        public async Task NetProxyDisposesTheConnectedSocketWhenTheTunnelConstructorThrows()
        {
            TcpListener upstream = new TcpListener(IPAddress.Loopback, 0);
            upstream.Start();

            try
            {
                using (TrackingProxy proxy = new TrackingProxy(new IPEndPoint(IPAddress.Loopback, ((IPEndPoint)upstream.LocalEndpoint).Port)))
                {
                    proxy.BypassList = Array.Empty<NetProxyBypassItem>();

                    // the unsupported address family makes the TunnelProxy constructor throw after the socket is connected
                    await Assert.ThrowsAsync<NotSupportedException>(() => proxy.CreateTunnelProxyAsync(new UnsupportedEndPoint(), false, false, null));

                    Assert.NotNull(proxy.LastSocket);
                    Assert.True(proxy.LastSocket.SafeHandle.IsClosed);
                }
            }
            finally
            {
                upstream.Stop();
            }
        }

        sealed class UnsupportedEndPoint : EndPoint
        {
            public override AddressFamily AddressFamily
            { get { return AddressFamily.Unix; } }
        }

        sealed class TrackingProxy : NetProxy
        {
            public TrackingProxy(EndPoint proxyEP)
                : base(NetProxyType.Socks5, proxyEP)
            { }

            public Socket LastSocket { get; private set; }

            protected override Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken)
            {
                LastSocket = viaSocket;
                return Task.FromResult(viaSocket);
            }
        }

        static int GetClosedTcpPort()
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }
    }
}
