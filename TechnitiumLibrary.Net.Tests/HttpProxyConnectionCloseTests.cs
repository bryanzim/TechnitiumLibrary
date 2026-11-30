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
    public sealed class HttpProxyConnectionCloseTests
    {
        [Fact]
        public void ForceConnectionCloseAddsConnectionCloseToTheForwardedHeaders()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Connection", "keep-alive");
            headers.Add("Keep-Alive", "timeout=5");

            HttpProxyServer.SanitizeForwardHeaders(headers);
            HttpProxyServer.ForceConnectionClose(headers);

            string forwarded = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Connection: close", forwarded);
            Assert.DoesNotContain("keep-alive", forwarded, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Keep-Alive", forwarded);
            Assert.Contains("Host: example.com", forwarded);
        }

        [Fact]
        public void ForceConnectionCloseReplacesAnExistingValueAndToleratesNull()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Connection", "upgrade");

            HttpProxyServer.ForceConnectionClose(headers);

            Assert.Equal("close", headers[HttpRequestHeader.Connection]);
            HttpProxyServer.ForceConnectionClose(null);
        }

        [Theory]
        [InlineData("Connection: keep-alive\r\n")]
        [InlineData("Proxy-Connection: keep-alive\r\n")]
        [InlineData("")]
        public async Task PlainHttpRequestIsForwardedToTheOriginWithConnectionClose(string clientConnectionHeader)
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
                    string request = "GET http://127.0.0.1:" + originPort.ToString(CultureInfo.InvariantCulture) + "/x HTTP/1.1\r\nHost: 127.0.0.1\r\n" + clientConnectionHeader + "\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(request));

                    string forwarded = await received.WaitAsync(TimeSpan.FromSeconds(5));

                    Assert.Contains("\r\nConnection: close\r\n", forwarded);
                    Assert.DoesNotContain("keep-alive", forwarded, StringComparison.OrdinalIgnoreCase);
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
