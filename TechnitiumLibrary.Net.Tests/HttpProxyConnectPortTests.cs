using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyConnectPortTests
    {
        [Theory]
        [InlineData("CONNECT 127.0.0.1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")]
        [InlineData("CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n")]
        [InlineData("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n")]
        public async Task ConnectWithoutAnExplicitPortIsRejected(string request)
        {
            RecordingConnectionManager connections = new RecordingConnectionManager();

            using (HttpProxyServer proxy = new HttpProxyServer(connections))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
                string response = await ReadResponseAsync(stream);

                Assert.StartsWith("HTTP/1.1 400", response);
                Assert.Contains("explicit port", response);
                Assert.Equal(0, connections.ConnectCount);
            }
        }

        [Fact]
        public async Task ConnectWithAnExplicitPortReachesTheOrigin()
        {
            using (TcpListener origin = new TcpListener(IPAddress.Loopback, 0))
            {
                origin.Start();
                int port = ((IPEndPoint)origin.LocalEndpoint).Port;
                Task<TcpClient> accepted = origin.AcceptTcpClientAsync();

                using (HttpProxyServer proxy = new HttpProxyServer())
                using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
                using (NetworkStream stream = client.GetStream())
                {
                    string request = "CONNECT 127.0.0.1:" + port + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
                    string response = await ReadResponseAsync(stream);

                    Assert.StartsWith("HTTP/1.1 200", response);
                    using (TcpClient originClient = await accepted.WaitAsync(TimeSpan.FromSeconds(5)))
                        Assert.True(originClient.Connected);
                }
            }
        }

        static async Task<string> ReadResponseAsync(NetworkStream stream)
        {
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                byte[] buffer = new byte[2048];
                int total = 0;

                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), timeout.Token);
                    if (read < 1)
                        break;

                    total += read;
                    string text = Encoding.ASCII.GetString(buffer, 0, total);
                    if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                        return text;
                }

                return Encoding.ASCII.GetString(buffer, 0, total);
            }
        }

        sealed class RecordingConnectionManager : IProxyServerConnectionManager
        {
            public int ConnectCount;

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                ConnectCount++;
                throw new InvalidOperationException("CONNECT should have been rejected before dialing " + remoteEP);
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
