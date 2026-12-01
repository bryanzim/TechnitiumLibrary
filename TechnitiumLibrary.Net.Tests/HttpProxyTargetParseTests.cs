using System.Net;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyTargetParseTests
    {
        [Fact]
        public void AbsoluteHttpUriIsAccepted()
        {
            Assert.True(HttpProxyServer.TryParseHttpProxyTarget("http://example.com:8080/path?q=1", null, out EndPoint ep, out string path));
            Assert.Equal("example.com", ((DomainEndPoint)ep).Address);
            Assert.Equal(8080, ep.GetPort());
            Assert.Equal("/path?q=1", path);
        }

        [Fact]
        public void AbsoluteHttpsUriIsRejected()
        {
            Assert.False(HttpProxyServer.TryParseHttpProxyTarget("https://example.com/secret", "example.com", out EndPoint ep, out _));
            Assert.Null(ep);
        }

        [Fact]
        public void NonHttpAbsoluteUriFallsBackToHostHeader()
        {
            Assert.True(HttpProxyServer.TryParseHttpProxyTarget("ftp://files.example/x", "example.com", out EndPoint ep, out string path));
            Assert.Equal("example.com", ((DomainEndPoint)ep).Address);
            Assert.Equal(80, ep.GetPort());
            Assert.Equal("ftp://files.example/x", path);
        }

        [Fact]
        public void OriginFormUsesHostHeader()
        {
            Assert.True(HttpProxyServer.TryParseHttpProxyTarget("/index.html", "example.com:443", out EndPoint ep, out string path));
            Assert.Equal(443, ep.GetPort());
            Assert.Equal("/index.html", path);
        }
    }
}
