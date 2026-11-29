using System;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Http3DohTargetHostTests
    {
        [Fact]
        public void Http3SslTargetHostIsTheDohHostNotTheTunnel()
        {
            Uri doh = new Uri("h3://dns.example.com/dns-query");

            Assert.Equal("dns.example.com", HttpsClientConnection.Http3SslTargetHost(doh));
            Assert.NotEqual("127.0.0.1", HttpsClientConnection.Http3SslTargetHost(doh));
        }
    }
}
