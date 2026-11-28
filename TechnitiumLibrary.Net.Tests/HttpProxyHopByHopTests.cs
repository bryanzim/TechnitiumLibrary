using System.Net;
using System.Text;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyHopByHopTests
    {
        [Fact]
        public void HopByHopAndConnectionListedHeadersAreRemoved()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Connection", "close, X-Custom");
            headers.Add("Keep-Alive", "timeout=5");
            headers.Add("Proxy-Connection", "keep-alive");
            headers.Add("TE", "trailers");
            headers.Add("Trailer", "Expires");
            headers.Add("Upgrade", "websocket");
            headers.Add("X-Custom", "secret");
            headers.Add("X-Other", "keep");
            headers.Add("Transfer-Encoding", "chunked");
            headers.Add("Content-Length", "5");

            HttpProxyServer.SanitizeForwardHeaders(headers);

            string forwarded = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Host: example.com", forwarded);
            Assert.Contains("X-Other: keep", forwarded);
            Assert.Contains("Transfer-Encoding: chunked", forwarded);
            Assert.DoesNotContain("Content-Length", forwarded);
            Assert.DoesNotContain("Connection:", forwarded);
            Assert.DoesNotContain("Keep-Alive", forwarded);
            Assert.DoesNotContain("Proxy-Connection", forwarded);
            Assert.DoesNotContain("\r\nTE:", forwarded);
            Assert.DoesNotContain("Trailer:", forwarded);
            Assert.DoesNotContain("Upgrade:", forwarded);
            Assert.DoesNotContain("X-Custom", forwarded);
        }

        [Fact]
        public void ConnectionOptionNamesAreTrimmedAndCaseInsensitive()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Connection", " close,  X-Request-Id ,keep-alive");
            headers.Add("X-Request-Id", "abc");
            headers.Add("Keep-Alive", "timeout=5");
            headers.Add("Accept", "text/plain");

            HttpProxyServer.SanitizeForwardHeaders(headers);

            string forwarded = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Host: example.com", forwarded);
            Assert.Contains("Accept: text/plain", forwarded);
            Assert.DoesNotContain("X-Request-Id", forwarded);
            Assert.DoesNotContain("Keep-Alive", forwarded);
            Assert.DoesNotContain("Connection:", forwarded);
        }

        [Fact]
        public void ConnectionTransferEncodingIsNotForwarded()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Connection", "transfer-encoding");
            headers.Add("Transfer-Encoding", "chunked");
            headers.Add("Content-Length", "5");

            HttpProxyServer.SanitizeForwardHeaders(headers);

            string forwarded = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Host: example.com", forwarded);
            Assert.DoesNotContain("Transfer-Encoding", forwarded);
            Assert.DoesNotContain("Content-Length", forwarded);
            Assert.DoesNotContain("Connection:", forwarded);
        }

        [Fact]
        public void FixedLengthRequestKeepsContentLengthAndDropsProxyHeaders()
        {
            WebHeaderCollection headers = new WebHeaderCollection();
            headers.Add("Host", "example.com");
            headers.Add("Content-Length", "5");
            headers.Add("Accept", "text/plain");
            headers.Add("Proxy-Authorization", "Basic eA==");

            HttpProxyServer.SanitizeForwardHeaders(headers);

            string forwarded = Encoding.ASCII.GetString(headers.ToByteArray());
            Assert.Contains("Host: example.com", forwarded);
            Assert.Contains("Content-Length: 5", forwarded);
            Assert.Contains("Accept: text/plain", forwarded);
            Assert.DoesNotContain("Proxy-Authorization", forwarded);
        }
    }
}
