using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetProxyBypassStrictAddressTests
    {
        [Theory]
        [InlineData("10")]
        [InlineData("127.1")]
        [InlineData("10.1")]
        [InlineData("010.0.0.1")]
        [InlineData("127.0.0.01")]
        [InlineData("0x7f.0.0.1")]
        [InlineData("0x7f000001")]
        [InlineData("2130706433")]
        [InlineData("10/8")]
        [InlineData("127.1/8")]
        public void ShorthandAndAmbiguousIPv4FormsAreRejected(string value)
        {
            Assert.Throws<NetProxyException>(() => new NetProxyBypassItem(value));
        }

        [Fact]
        public void ShorthandRuleDoesNotBecomeAHostNameRule()
        {
            Assert.Throws<NetProxyException>(() => new NetProxyBypassItem("127.1"));
        }

        [Theory]
        [InlineData("10.0.0.1", "10.0.0.1", true)]
        [InlineData("10.0.0.1", "10.0.0.2", false)]
        [InlineData("127.0.0.1", "127.0.0.1", true)]
        [InlineData("127.0.0.0/8", "127.1.2.3", true)]
        [InlineData("10.0.0.0/8", "11.0.0.1", false)]
        [InlineData("10.0.0.1/32", "10.0.0.1", true)]
        [InlineData("::1", "::1", true)]
        [InlineData("2001:db8::/32", "2001:db8::5", true)]
        [InlineData("2001:db8::1/128", "2001:db8::1", true)]
        public void StrictAddressesAndNetworksStillMatch(string rule, string address, bool expected)
        {
            Assert.Equal(expected, new NetProxyBypassItem(rule).IsMatching(new IPEndPoint(IPAddress.Parse(address), 80)));
        }

        [Fact]
        public void ShorthandIsNotInterpretedAsLoopbackOrPrivate()
        {
            // "127.1" would be 127.0.0.1 and "010.0.0.1" 8.0.0.1 (octal) or 10.0.0.1 (decimal) to a lenient parser; neither may silently bypass anything.
            foreach (string value in new[] { "127.1", "010.0.0.1", "10" })
                Assert.ThrowsAny<NetProxyException>(() => new NetProxyBypassItem(value));
        }

        [Theory]
        [InlineData("example.com")]
        [InlineData("localhost")]
        [InlineData("mail.example.com")]
        public void HostNamesAreStillAccepted(string value)
        {
            NetProxyBypassItem item = new NetProxyBypassItem(value);

            Assert.True(item.IsMatching(new DomainEndPoint(value, 80)));
            Assert.False(item.IsMatching(new IPEndPoint(IPAddress.Loopback, 80)));
        }
    }
}
