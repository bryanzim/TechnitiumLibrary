using System.Text;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksDomainAsciiTests
    {
        [Fact]
        public void AsciiDomainNamesAreAccepted()
        {
            Assert.Equal("example.com", SocksProxyServer.DecodeAsciiDomainName(Encoding.ASCII.GetBytes("example.com")));
        }

        [Fact]
        public void NonAsciiDomainBytesAreRejected()
        {
            Assert.Throws<SocksProxyException>(() => SocksProxyServer.DecodeAsciiDomainName(new byte[] { 0xC3, 0xA9 }));
        }
    }
}
