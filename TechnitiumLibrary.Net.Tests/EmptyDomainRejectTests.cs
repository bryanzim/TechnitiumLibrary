using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class EmptyDomainRejectTests
    {
        [Fact]
        public void DomainEndPointRejectsAnEmptyName()
        {
            Assert.Throws<ArgumentException>(() => new DomainEndPoint("", 443));

            DomainEndPoint ep = new DomainEndPoint("example.com", 443);
            Assert.Throws<ArgumentException>(() => ep.Address = "");
            Assert.Equal("example.com", ep.Address);
        }

        [Theory]
        [InlineData(":443")]
        [InlineData("")]
        public void ParsingAnEmptyHostFails(string value)
        {
            Assert.False(DomainEndPoint.TryParse(value, out _));
            Assert.False(EndPointExtensions.TryParse(value, out _));
        }

        [Fact]
        public void SocksDomainDecodeRejectsAZeroLengthName()
        {
            Assert.Throws<SocksProxyException>(() => SocksProxyServer.DecodeAsciiDomainName(Array.Empty<byte>()));
        }

        [Fact]
        public async Task SocksDomainAddressWithZeroLengthIsRejected()
        {
            // ATYP=3, length 0, port 443
            using (MemoryStream stream = new MemoryStream(new byte[] { 3, 0, 0x01, 0xBB }))
            {
                await Assert.ThrowsAsync<SocksProxyException>(() => SocksProxyServer.ReadEndPointAsync(stream, CancellationToken.None));
            }
        }

        [Fact]
        public async Task SocksDomainAddressWithANameStillParses()
        {
            byte[] name = Encoding.ASCII.GetBytes("example.com");
            byte[] request = new byte[1 + 1 + name.Length + 2];
            request[0] = 3;
            request[1] = (byte)name.Length;
            Buffer.BlockCopy(name, 0, request, 2, name.Length);
            request[^2] = 0x01;
            request[^1] = 0xBB;

            using (MemoryStream stream = new MemoryStream(request))
            {
                EndPoint ep = await SocksProxyServer.ReadEndPointAsync(stream, CancellationToken.None);
                Assert.Equal(new DomainEndPoint("example.com", 443), ep);
            }
        }

        [Fact]
        public async Task HttpConnectWithAnEmptyHostIsRejected()
        {
            using (HttpProxyServer proxy = new HttpProxyServer())
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n"));

                using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                {
                    byte[] buffer = new byte[512];
                    int read = await stream.ReadAsync(buffer, timeout.Token);
                    string response = Encoding.ASCII.GetString(buffer, 0, read);

                    Assert.StartsWith("HTTP/1.1 400", response);
                }
            }
        }
    }
}
