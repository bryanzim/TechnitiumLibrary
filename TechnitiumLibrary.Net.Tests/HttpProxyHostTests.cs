using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyHostTests
    {
        [Fact]
        public void OriginHostFollowsTheAbsoluteUri()
        {
            Assert.Equal("example.com", HttpProxyServer.FormatOriginHost(new Uri("http://example.com/a")));
            Assert.Equal("example.com:8443", HttpProxyServer.FormatOriginHost(new Uri("https://EXAMPLE.com:8443/a")));
            Assert.Equal("[2001:db8::1]", HttpProxyServer.FormatOriginHost(new Uri("http://[2001:db8::1]/")));
            Assert.Equal("[2001:db8::1]:8080", HttpProxyServer.FormatOriginHost(new Uri("http://[2001:db8::1]:8080/")));

            WebHeaderCollection headers = new WebHeaderCollection();
            headers[HttpRequestHeader.Host] = "evil.example";
            HttpProxyServer.SetHostFromRequestUri(headers, new Uri("http://127.0.0.1:9/x"));
            Assert.Equal("127.0.0.1:9", headers[HttpRequestHeader.Host]);
        }

        [Fact]
        public async Task AMismatchedHostHeaderIsRewrittenToTheRequestUri()
        {
            using (TcpListener origin = new TcpListener(IPAddress.Loopback, 0))
            {
                origin.Start();
                int originPort = ((IPEndPoint)origin.LocalEndpoint).Port;
                Task<string> received = ReadOriginRequestAsync(origin);

                using (HttpProxyServer proxy = new HttpProxyServer())
                using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
                using (NetworkStream stream = client.GetStream())
                {
                    string request = "GET http://127.0.0.1:" + originPort.ToString(CultureInfo.InvariantCulture) + "/x HTTP/1.1\r\nHost: evil.example\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(request));

                    string forwarded = await received;
                    Assert.Contains("Host: 127.0.0.1:" + originPort.ToString(CultureInfo.InvariantCulture), forwarded);
                    Assert.DoesNotContain("evil.example", forwarded);
                }
            }
        }

        static async Task<string> ReadOriginRequestAsync(TcpListener origin)
        {
            using (TcpClient client = await origin.AcceptTcpClientAsync())
            using (NetworkStream stream = client.GetStream())
            {
                byte[] buffer = new byte[2048];
                int total = 0;

                while (total < buffer.Length)
                {
                    int bytesRead = await stream.ReadAsync(buffer, total, buffer.Length - total);
                    if (bytesRead < 1)
                        break;

                    total += bytesRead;

                    if (Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n"))
                        break;
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                return Encoding.ASCII.GetString(buffer, 0, total);
            }
        }
    }
}
