using System.Net;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RevocationProxyHopTests
    {
        [Fact]
        public void ProxyLoopbackHopMatchesAllowedEndpoint()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Loopback, 8888);
            Assert.True(RevocationCertificate.IsSameEndPoint(new DnsEndPoint("127.0.0.1", 8888), proxy));
            Assert.True(RevocationCertificate.IsSameEndPoint(new DnsEndPoint("localhost", 8888), proxy));
            Assert.False(RevocationCertificate.IsSameEndPoint(new DnsEndPoint("127.0.0.1", 9999), proxy));
            Assert.True(RevocationCertificate.IsSameEndPoint(new IPEndPoint(IPAddress.Parse("::ffff:127.0.0.1"), 8888), proxy));
        }
    }
}
