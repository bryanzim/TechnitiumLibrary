using System.IO;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolV1StrictTests
    {
        static Task<ProxyProtocolStream> ParseAsync(string line)
        {
            return ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(Encoding.ASCII.GetBytes(line + "\r\n")));
        }

        [Theory]
        [InlineData("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443 extra")]
        [InlineData("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443 ")]
        [InlineData("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443  ")]
        [InlineData("PROXY TCP4  192.0.2.1 198.51.100.2 56324 443")]
        [InlineData("PROXY TCP4 192.0.2.1 198.51.100.2 56324")]
        [InlineData("PROXY TCP6 2001:db8::1 2001:db8::2 1 2 3")]
        public async Task Version1RejectsMissingEmptyAndTrailingTokens(string line)
        {
            await Assert.ThrowsAsync<InvalidDataException>(() => ParseAsync(line));
        }

        [Theory]
        [InlineData("010.0.0.1")]
        [InlineData("192.0.2.01")]
        [InlineData("192.0.2.+1")]
        [InlineData("192.0.2.1 ")]
        [InlineData("192.0.2.256")]
        [InlineData("192.0.2.0x1")]
        [InlineData("192.0.2")]
        [InlineData("192.0.2.1.5")]
        [InlineData("192.0.2.\u0661")] //arabic-indic digit
        public void Version1RejectsAmbiguousIpv4Octets(string address)
        {
            Assert.False(ProxyProtocolStream.TryParseProxyV1Address(address, System.Net.Sockets.AddressFamily.InterNetwork, out _));
        }

        [Fact]
        public void Version1AcceptsPlainDecimalOctets()
        {
            Assert.True(ProxyProtocolStream.TryParseProxyV1Address("0.0.0.0", System.Net.Sockets.AddressFamily.InterNetwork, out IPAddress address));
            Assert.Equal(IPAddress.Any, address);

            Assert.True(ProxyProtocolStream.TryParseProxyV1Address("192.0.2.10", System.Net.Sockets.AddressFamily.InterNetwork, out address));
            Assert.Equal(IPAddress.Parse("192.0.2.10"), address);
        }

        [Fact]
        public async Task Version1StillParsesWellFormedHeadersAndUnknown()
        {
            ProxyProtocolStream tcp4 = await ParseAsync("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443");
            Assert.Equal(IPAddress.Parse("198.51.100.2"), tcp4.DestinationAddress);
            Assert.Equal((ushort)443, tcp4.DestinationPort);

            ProxyProtocolStream tcp6 = await ParseAsync("PROXY TCP6 2001:db8::1 2001:db8::2 1 2");
            Assert.Equal(IPAddress.Parse("2001:db8::1"), tcp6.SourceAddress);

            //UNKNOWN may be followed by anything
            ProxyProtocolStream unknown = await ParseAsync("PROXY UNKNOWN ffff::1 ffff::2 65535 65535 whatever");
            Assert.Equal(System.Net.Sockets.AddressFamily.Unknown, unknown.AddressFamily);
        }
    }
}
