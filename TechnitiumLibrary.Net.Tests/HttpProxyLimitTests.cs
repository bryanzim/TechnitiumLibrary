using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Http;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyLimitTests
    {
        [Fact]
        public async Task ContentLongerThanTheProxyCapIsRejected()
        {
            string request = "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: " + (HttpProxyServer.MAX_PROXY_CONTENT_LENGTH + 1) + "\r\n\r\n";

            await Assert.ThrowsAsync<HttpRequestException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(Encoding.ASCII.GetBytes(request)), HttpProxyServer.MAX_PROXY_CONTENT_LENGTH));
        }

        [Fact]
        public async Task ASmallBodyWithinTheProxyCapIsAccepted()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nping");
            HttpRequest httpRequest = await HttpRequest.ReadRequestAsync(new MemoryStream(request), HttpProxyServer.MAX_PROXY_CONTENT_LENGTH);

            Assert.Equal("ping", Encoding.ASCII.GetString(ReadExact(httpRequest.InputStream, 4)));
        }

        [Fact]
        public async Task TheProxyServerRejectsAnOversizedRequestBody()
        {
            using (HttpProxyServer proxy = new HttpProxyServer())
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                string request = "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: " + (HttpProxyServer.MAX_PROXY_CONTENT_LENGTH + 1) + "\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(request), timeout.Token);

                string response = await ReadResponseAsync(stream, timeout.Token);

                // Client-caused parse failures are a 400 with a fixed body; the internal message is no longer echoed.
                Assert.StartsWith("HTTP/1.1 400", response);
                Assert.DoesNotContain("max content length", response);
            }
        }

        static async Task<string> ReadResponseAsync(NetworkStream stream, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[2048];
            int total = 0;

            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), cancellationToken);
                if (read < 1)
                    break;

                total += read;
                string text = Encoding.ASCII.GetString(buffer, 0, total);
                if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                    return text;
            }

            return Encoding.ASCII.GetString(buffer, 0, total);
        }

        static byte[] ReadExact(Stream stream, int count)
        {
            byte[] body = new byte[count];
            int read = 0;

            while (read < count)
            {
                int n = stream.Read(body, read, count - read);
                if (n < 1)
                    break;

                read += n;
            }

            Assert.Equal(count, read);
            return body;
        }
    }
}
