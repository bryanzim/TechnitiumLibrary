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
    public sealed class HttpProxyFramingTests
    {
        [Fact]
        public void ConnectionContentLengthIsStrippedThenRestored()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Content-Length", " 5 ");
            headers.Add("Connection", "close, content-length");
            headers.Add("Accept", "text/plain");

            HttpProxyServer.ForwardBodyFraming framing = HttpProxyServer.CaptureForwardFraming(headers);
            HttpProxyServer.SanitizeForwardHeaders(headers);

            string stripped = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.DoesNotContain("Content-Length", stripped);
            Assert.DoesNotContain("Connection:", stripped);
            Assert.Contains("Host: example.com", stripped);
            Assert.Contains("Accept: text/plain", stripped);
            Assert.False(framing.Chunked);
            Assert.True(framing.HasContentLength);
            Assert.Equal(5, framing.ContentLength);

            HttpProxyServer.RestoreForwardFraming(headers, framing);

            string restored = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Content-Length: 5", restored);
            Assert.Contains("Host: example.com", restored);
            Assert.Contains("Accept: text/plain", restored);
            Assert.DoesNotContain("Connection:", restored);
            Assert.Equal(1, CountOf(restored, "Content-Length:"));
        }

        [Fact]
        public void ConnectionTransferEncodingIsStrippedThenRestoredAsChunked()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Content-Length", "5");
            headers.Add("Transfer-Encoding", "chunked");
            headers.Add("Connection", "transfer-encoding, content-length");

            HttpProxyServer.ForwardBodyFraming framing = HttpProxyServer.CaptureForwardFraming(headers);
            HttpProxyServer.SanitizeForwardHeaders(headers);

            string stripped = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.DoesNotContain("Transfer-Encoding", stripped);
            Assert.DoesNotContain("Content-Length", stripped);
            Assert.DoesNotContain("Connection:", stripped);
            Assert.True(framing.Chunked);
            Assert.False(framing.HasContentLength);

            HttpProxyServer.RestoreForwardFraming(headers, framing);

            string restored = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Transfer-Encoding: chunked", restored);
            Assert.Contains("Host: example.com", restored);
            Assert.DoesNotContain("Content-Length", restored);
            Assert.DoesNotContain("Connection:", restored);
        }

        [Fact]
        public async Task ProxiedContentLengthSurvivesConnectionSanitization()
        {
            await AssertForwardedBodyAsync("Content-Length: 5\r\nConnection: content-length\r\n\r\nhello", "hello", false);
        }

        [Fact]
        public async Task ProxiedChunkedBodySurvivesConnectionSanitization()
        {
            await AssertForwardedBodyAsync("Transfer-Encoding: chunked\r\nConnection: transfer-encoding\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "5\r\nhello\r\n0\r\n\r\n", true);
        }

        static async Task AssertForwardedBodyAsync(string headerAndBody, string expectedBody, bool chunked)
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
                    string request = "POST http://127.0.0.1:" + originPort + "/x HTTP/1.1\r\nHost: 127.0.0.1:" + originPort + "\r\n" + headerAndBody;
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(request));

                    string forwarded = await received;
                    int split = forwarded.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    Assert.True(split > 0);
                    string headers = forwarded.Substring(0, split);
                    string body = forwarded.Substring(split + 4);

                    Assert.Equal(expectedBody, body);
                    //the client's Connection header is dropped and replaced by the proxy's own Connection: close
                    Assert.Equal(1, CountOf(headers, "Connection:"));
                    Assert.Contains("Connection: close", headers);
                    Assert.Equal(chunked ? 0 : 1, CountOf(headers, "Content-Length:"));

                    if (chunked)
                    {
                        Assert.Contains("Transfer-Encoding: chunked", headers);
                        Assert.DoesNotContain("Content-Length:", headers);
                    }
                    else
                    {
                        Assert.Contains("Content-Length: " + expectedBody.Length.ToString(), headers);
                        Assert.DoesNotContain("Transfer-Encoding:", headers);
                    }
                }
            }
        }

        static async Task<string> ReadOriginRequestAsync(TcpListener origin)
        {
            using (TcpClient client = await origin.AcceptTcpClientAsync())
            using (NetworkStream stream = client.GetStream())
            using (CancellationTokenSource timeout = new CancellationTokenSource(5000))
            {
                byte[] buffer = new byte[4096];
                int total = 0;
                int headerEnd = -1;

                while (total < buffer.Length)
                {
                    int bytesRead = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), timeout.Token);
                    if (bytesRead < 1)
                        break;

                    total += bytesRead;
                    headerEnd = IndexOf(buffer, total, Encoding.ASCII.GetBytes("\r\n\r\n"));
                    if (headerEnd < 0)
                        continue;

                    string headers = Encoding.ASCII.GetString(buffer, 0, headerEnd);
                    if (headers.IndexOf("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        while (Encoding.ASCII.GetString(buffer, 0, total).IndexOf("0\r\n\r\n", StringComparison.Ordinal) < 0)
                        {
                            int more = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), timeout.Token);
                            if (more < 1)
                                break;

                            total += more;
                        }
                    }
                    else
                    {
                        int contentLength = ParseContentLength(headers);
                        int bodyHave = total - (headerEnd + 4);
                        while ((contentLength > bodyHave) && (total < buffer.Length))
                        {
                            int more = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), timeout.Token);
                            if (more < 1)
                                break;

                            total += more;
                            bodyHave = total - (headerEnd + 4);
                        }
                    }

                    break;
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), timeout.Token);
                return Encoding.ASCII.GetString(buffer, 0, total);
            }
        }

        static int ParseContentLength(string headers)
        {
            int marker = headers.IndexOf("Content-Length:", StringComparison.OrdinalIgnoreCase);
            if (marker < 0)
                return 0;

            int start = marker + "Content-Length:".Length;
            int end = headers.IndexOf("\r\n", start, StringComparison.Ordinal);
            if (end < 0)
                end = headers.Length;

            string value = headers.Substring(start, end - start).Trim();
            int length;
            if (!int.TryParse(value, out length) || (length < 0))
                return 0;

            return length;
        }

        static int IndexOf(byte[] buffer, int count, byte[] pattern)
        {
            for (int i = 0; i + pattern.Length <= count; i++)
            {
                bool match = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (buffer[i + j] != pattern[j])
                    {
                        match = false;
                        break;
                    }
                }

                if (match)
                    return i;
            }

            return -1;
        }

        static int CountOf(string text, string value)
        {
            int count = 0;
            int index = 0;

            while ((index = text.IndexOf(value, index, StringComparison.Ordinal)) >= 0)
            {
                count++;
                index += value.Length;
            }

            return count;
        }
    }
}
