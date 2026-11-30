using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    [Collection(ProcessHandleCountCollection.Name)]
    public sealed class InterfaceBoundConnectTests
    {
        [Fact]
        public async Task ARefusedInterfaceBoundConnectReleasesTheSocket()
        {
            InterfaceBoundProxyServerConnectionManager manager = new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback);
            IPEndPoint refused = RefusedEndPoint();

            await Assert.ThrowsAnyAsync<SocketException>(() => manager.ConnectAsync(refused));

            int before = Process.GetCurrentProcess().HandleCount;

            for (int i = 0; i < 16; i++)
            {
                try
                {
                    await manager.ConnectAsync(refused);
                }
                catch (SocketException)
                { }
            }

            int after = Process.GetCurrentProcess().HandleCount;
            Assert.True(after - before < 8, "Socket handles were left open. Handle count grew from " + before + " to " + after + ".");
        }

        [Fact]
        public async Task AnInterfaceBoundConnectCanStillSucceed()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<TcpClient> accept = listener.AcceptTcpClientAsync();

                using (Socket socket = await new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback).ConnectAsync((IPEndPoint)listener.LocalEndpoint))
                {
                    Assert.True(socket.Connected);
                }

                using (TcpClient accepted = await accept)
                { }
            }
        }

        static IPEndPoint RefusedEndPoint()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                return new IPEndPoint(IPAddress.Loopback, port);
            }
        }
    }
}
