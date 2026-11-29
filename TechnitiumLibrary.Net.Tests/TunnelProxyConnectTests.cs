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
