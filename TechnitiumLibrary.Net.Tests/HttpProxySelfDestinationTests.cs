using System.Net;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxySelfDestinationTests
    {
        [Fact]
        public void MatchingAddressAndPortIsSelf()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8081), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 8080), proxy));
        }

        [Fact]
        public void ListenerOnAnyRejectsLocalAddressesOnTheSamePort()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Any, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 8080), proxy)); //remote host on the same port is not this listener
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 9), proxy));
        }

        [Fact]
        public void LocalhostHostnamesOnTheProxyPortAreSelf()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new DomainEndPoint("localhost", 8080), proxy));
            Assert.True(HttpProxyServer.IsLoopbackHostName("localhost."));
            Assert.True(HttpProxyServer.IsSelfDestination(new DomainEndPoint("app.localhost", 8080), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new DomainEndPoint("localhost", 9), proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new DomainEndPoint("example.com", 8080), proxy));
        }

        [Fact]
        public void MappedLoopbackAddressesAreSelf()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("::ffff:127.0.0.1"), 8080), proxy));
        }

        [Fact]
        public void ProxyCredentialsMustBeAscii()
        {
            Assert.Equal("alice:secret", HttpProxyServer.DecodeAsciiCredential(System.Text.Encoding.ASCII.GetBytes("alice:secret")));
            Assert.Throws<HttpProxyServerException>(() => HttpProxyServer.DecodeAsciiCredential(new byte[] { 0xC3, 0xA9 }));
        }
    }
}

