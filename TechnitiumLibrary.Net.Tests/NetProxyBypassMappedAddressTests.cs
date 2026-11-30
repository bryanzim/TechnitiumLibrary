using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetProxyBypassMappedAddressTests
    {
        static bool Matches(string rule, string address)
        {
            return new NetProxyBypassItem(rule).IsMatching(new IPEndPoint(IPAddress.Parse(address), 80));
        }

        [Fact]
        public void MappedLoopbackMatchesTheLoopbackNetwork()
        {
            Assert.True(Matches("127.0.0.0/8", "::ffff:127.0.0.1"));
            Assert.True(Matches("127.0.0.0/8", "::ffff:127.8.9.10"));
            Assert.True(Matches("127.0.0.0/8", "127.0.0.1"));
        }

        [Fact]
        public void MappedAddressMatchesAnIPv4HostRule()
        {
            Assert.True(Matches("10.1.2.3", "::ffff:10.1.2.3"));
            Assert.False(Matches("10.1.2.3", "::ffff:10.1.2.4"));
        }

        [Fact]
        public void MappedAddressOutsideTheNetworkDoesNotMatch()
        {
            Assert.False(Matches("127.0.0.0/8", "::ffff:128.0.0.1"));
            Assert.False(Matches("10.0.0.0/8", "::ffff:192.0.2.1"));
        }

        [Fact]
        public void MappedHostRuleMatchesTheIPv4Address()
        {
            Assert.True(Matches("::ffff:10.1.2.3", "10.1.2.3"));
            Assert.True(Matches("::ffff:10.1.2.3", "::ffff:10.1.2.3"));
        }

        [Fact]
        public void NativeIPv6RulesAreUnaffected()
        {
            Assert.True(Matches("2001:db8::/32", "2001:db8::1"));
            Assert.False(Matches("2001:db8::/32", "2001:db9::1"));
            Assert.True(Matches("::1", "::1"));
            Assert.False(Matches("::1", "127.0.0.1"));
        }
    }
}
