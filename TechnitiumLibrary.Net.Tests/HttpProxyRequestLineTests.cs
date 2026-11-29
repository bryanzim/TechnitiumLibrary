using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyRequestLineTests
    {
        [Fact]
        public void ACleanRequestLineIsForwarded()
        {
            Assert.Equal("GET /x HTTP/1.1\r\n", HttpProxyServer.FormatOriginRequestLine("GET", "/x", "HTTP/1.1"));
        }

        [Theory]
        [InlineData("GET\nX-Evil:1", "/x", "HTTP/1.1")]
        [InlineData("GET", "/x\r\nX-Evil:1", "HTTP/1.1")]
        [InlineData("GET", "/x", "HTTP/1.1\nX-Evil:1")]
        [InlineData("GET\0", "/x", "HTTP/1.1")]
        public void ControlCharactersInTheStartLineAreRejected(string method, string path, string protocol)
        {
            Assert.Throws<HttpProxyServerException>(() => HttpProxyServer.FormatOriginRequestLine(method, path, protocol));
        }
    }
}
