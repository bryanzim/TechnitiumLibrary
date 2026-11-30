using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpClientSslTargetHostTests
    {
        [Theory]
        [InlineData("[2001:db8::1]:443", null, "2001:db8::1")]
        [InlineData("[2001:db8::1]", null, "2001:db8::1")]
        [InlineData("[2001:DB8::1]:853", null, "2001:DB8::1")]
        [InlineData("[::1]:443", null, "::1")]
        [InlineData("[::1]", null, "::1")]
        [InlineData("[2001:db8:0:0:0:0:0:1]:443", null, "2001:db8:0:0:0:0:0:1")]
        [InlineData("[fe80::1%1]:443", null, "fe80::1%1")]
        [InlineData("[::ffff:192.0.2.1]:443", null, "::ffff:192.0.2.1")]
        [InlineData("192.0.2.1:443", null, "192.0.2.1")]
        [InlineData("192.0.2.1", null, "192.0.2.1")]
        [InlineData("192.0.2.1:0", null, "192.0.2.1")]
        [InlineData("example.com:443", null, "example.com")]
        [InlineData("example.com:8443", null, "example.com")]
        [InlineData("example.com", null, "example.com")]
        [InlineData("www.example.com", null, "www.example.com")]
        [InlineData("localhost:443", null, "localhost")]
        [InlineData("2001:db8::1", null, "2001:db8::1")]
        [InlineData("2001:db8::1:443", null, "2001:db8::1:443")]
        [InlineData("example.com:abc", null, "example.com:abc")]
        [InlineData("example.com:", null, "example.com:")]
        [InlineData("[2001:db8::1]:abc", null, "[2001:db8::1]:abc")]
        [InlineData("[2001:db8::1]extra", null, "[2001:db8::1]extra")]
        public void HostHeaderPortIsStrippedOnlyWhenItIsNumeric(string hostHeader, string dnsEndPointHost, string expected)
        {
            Assert.Equal(expected, HttpClientNetworkHandler.GetSslTargetHost(hostHeader, dnsEndPointHost));
        }

        [Theory]
        [InlineData("[2001:db8::1]:443", "2001:db8::1", "2001:db8::1")]
        [InlineData("192.0.2.1:443", "192.0.2.1", "192.0.2.1")]
        [InlineData("example.com:443", "example.com", "example.com")]
        [InlineData("example.com", "example.com", "example.com")]
        [InlineData("other.example:443", "example.com", "example.com")]
        [InlineData(null, "example.com", "example.com")]
        [InlineData("", "www.example.com", "www.example.com")]
        [InlineData("[2001:db8::1]:443", "2001:db8::2", "2001:db8::2")]
        public void DnsEndPointHostIsPreferred(string hostHeader, string dnsEndPointHost, string expected)
        {
            Assert.Equal(expected, HttpClientNetworkHandler.GetSslTargetHost(hostHeader, dnsEndPointHost));
        }

        [Fact]
        public void BracketedIpv6HostIsNotCutAtTheFirstColon()
        {
            Assert.Equal("2001:db8::1", HttpClientNetworkHandler.GetSslTargetHost("[2001:db8::1]:443", null));
            Assert.Equal("2001:db8::1", HttpClientNetworkHandler.GetSslTargetHost("[2001:db8::1]", ""));
        }

        [Fact]
        public void MissingHostUsesNothing()
        {
            Assert.Null(HttpClientNetworkHandler.GetSslTargetHost(null, null));
            Assert.Equal("", HttpClientNetworkHandler.GetSslTargetHost("", null));
            Assert.Null(HttpClientNetworkHandler.GetSslTargetHost(null, ""));
        }
    }
}
