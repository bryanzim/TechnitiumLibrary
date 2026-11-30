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
    public sealed class ProxyServerLocalDestinationTests
    {
        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("::1")]
        [InlineData("10.0.0.5")]
        [InlineData("192.168.1.1")]
        [InlineData("172.16.0.9")]
        [InlineData("169.254.169.254")]
        [InlineData("100.64.0.1")]
        [InlineData("fe80::1")]
        [InlineData("fd00::1")]
        [InlineData("::ffff:10.1.2.3")]
        [InlineData("0.0.0.0")]
        public void LocalAndPrivateLiteralsAreLocalDestinations(string address)
        {
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse(address), 443)));
        }

        [Theory]
        [InlineData("8.8.8.8")]
        [InlineData("2001:4860:4860::8888")]
        public void PublicLiteralsAreNotLocalDestinations(string address)
        {
            Assert.False(HttpProxyServer.IsLocalDestination(new IPEndPoint(IPAddress.Parse(address), 443)));
        }

        [Theory]
        [InlineData("localhost", true)]
        [InlineData("LOCALHOST", true)]
        [InlineData("app.localhost", true)]
        [InlineData("metadata.google.internal", true)]
        [InlineData("localhost.localdomain", true)]
        [InlineData("LocalHost.LocalDomain", true)]
        [InlineData("printer.local", true)]
        [InlineData("db.internal", true)]
        [InlineData("nas.lan", true)]
        [InlineData("router.home.arpa", true)]
        [InlineData("home.arpa", true)]
        [InlineData("metadata.goog", true)]
        [InlineData("metadata", true)]
        [InlineData("instance-data", true)]
        [InlineData("example.com", false)]
        [InlineData("localdomain.example.com", false)]
        [InlineData("notlocal.example", false)]
        [InlineData("internal.example.com", false)]
        [InlineData("arpa", true)]
        [InlineData("fileserver", true)]
        [InlineData("intranet", true)]
        [InlineData("ip6-localhost", true)]
        [InlineData("ip6-loopback", true)]
        [InlineData("ip6-localnet", true)]
        [InlineData("wiki.corp", true)]
        [InlineData("wiki.intranet", true)]
        [InlineData("tv.home", true)]
        [InlineData("vault.private", true)]
        [InlineData("www.example.com", false)]
        [InlineData("example.org", false)]
        [InlineData("corp.example.com", false)]
        [InlineData("home.example.com", false)]
        [InlineData("private.example.com", false)]
        [InlineData("ip6-localhost.example.com", false)]
        public void DomainNamesAreClassified(string host, bool local)
        {
            Assert.Equal(local, HttpProxyServer.IsLocalDestination(new DomainEndPoint(host, 80)));
        }

        [Theory]
        [InlineData("fileserver.", true)]
        [InlineData("IP6-LOCALHOST.", true)]
        [InlineData("www.example.com.", false)]
        public void TrailingDotIsIgnoredWhenClassifyingHostNames(string host, bool local)
        {
            Assert.Equal(local, HttpProxyServer.IsInternalHostName(host) || HttpProxyServer.IsLoopbackHostName(host));
        }

        [Fact]
        public void OnlyChainedManagersBlockLocalDestinationsByDefault()
        {
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new DefaultProxyServerConnectionManager(), false));
            Assert.True(HttpProxyServer.ShouldBlockLocalDestinations(new ChainedConnectionManager(), false));
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new ChainedConnectionManager(), true));
        }

        [Fact]
        public async Task ResolveRejectsLocalDestinationsWhenBlocking()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            await Assert.ThrowsAsync<HttpProxyServerException>(() =>
                HttpProxyServer.ResolveDestinationNotSelfAsync(new IPEndPoint(IPAddress.Parse("169.254.169.254"), 80), proxy, resolveHostnames: false, blockLocalDestinations: true));

            await Assert.ThrowsAsync<HttpProxyServerException>(() =>
                HttpProxyServer.ResolveDestinationNotSelfAsync(new DomainEndPoint("localhost", 9), proxy, resolveHostnames: false, blockLocalDestinations: true));

            EndPoint allowed = await HttpProxyServer.ResolveDestinationNotSelfAsync(new IPEndPoint(IPAddress.Parse("10.0.0.5"), 80), proxy, resolveHostnames: false);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("10.0.0.5"), 80), allowed);
        }

        [Fact]
        public async Task HttpConnectToLocalDestinationIsRefusedUnderChainedManager()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (HttpProxyServer proxy = new HttpProxyServer(manager))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n"));
                string response = await ReadResponseAsync(stream);

                Assert.StartsWith("HTTP/1.1 400", response);
                Assert.Equal(0, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task HttpConnectToLocalDestinationIsAllowedWhenOptedIn()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (HttpProxyServer proxy = new HttpProxyServer(manager, allowLocalDestinations: true))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n"));
                string response = await ReadResponseAsync(stream);

                // the manager's connect failure (refused) is an upstream failure: 502
                Assert.StartsWith("HTTP/1.1 502", response);
                Assert.Equal(1, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task SocksConnectToLocalDestinationIsRefusedUnderChainedManager()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (SocksProxyServer proxy = new SocksProxyServer(manager))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                byte reply = await SocksConnectAsync(stream, IPAddress.Parse("10.0.0.5"), 80);

                Assert.Equal((byte)SocksProxyReplyCode.ConnectionNotAllowedByRuleset, reply);
                Assert.Equal(0, manager.ConnectCount);
            }
        }

        [Fact]
        public async Task SocksConnectToLocalDestinationIsAllowedWhenOptedIn()
        {
            ChainedConnectionManager manager = new ChainedConnectionManager();

            using (SocksProxyServer proxy = new SocksProxyServer(manager, allowLocalDestinations: true))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                byte reply = await SocksConnectAsync(stream, IPAddress.Parse("10.0.0.5"), 80);

                Assert.NotEqual((byte)SocksProxyReplyCode.ConnectionNotAllowedByRuleset, reply);
                Assert.Equal(1, manager.ConnectCount);
            }
        }

        static async Task<byte> SocksConnectAsync(NetworkStream stream, IPAddress address, int port)
        {
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                await stream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
                byte[] method = new byte[2];
                await stream.ReadExactlyAsync(method, timeout.Token);

                byte[] request = new byte[10];
                request[0] = 5;
                request[1] = 1;
                request[3] = 1;
                address.TryWriteBytes(request.AsSpan(4, 4), out _);
                request[8] = (byte)(port >> 8);
                request[9] = (byte)port;
                await stream.WriteAsync(request, timeout.Token);

                byte[] reply = new byte[10];
                await stream.ReadExactlyAsync(reply, timeout.Token);
                return reply[1];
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

        sealed class ChainedConnectionManager : IProxyServerConnectionManager
        {
            public int ConnectCount;

            public bool ResolvesDestinationsLocally
            { get { return false; } }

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
