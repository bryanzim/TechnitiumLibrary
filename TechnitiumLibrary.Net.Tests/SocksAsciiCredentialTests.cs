using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksAsciiCredentialTests
    {
        [Fact]
        public void AsciiCredentialsAreAccepted()
        {
            Assert.Equal("alice", SocksProxyAuthenticationRequest.DecodeAsciiCredential(System.Text.Encoding.ASCII.GetBytes("alice"), 5));
        }

        [Fact]
        public void NonAsciiCredentialsAreRejected()
        {
            Assert.Throws<SocksProxyException>(() => SocksProxyAuthenticationRequest.DecodeAsciiCredential(new byte[] { 0xC3, 0xA9 }, 2));
        }
    }
}
