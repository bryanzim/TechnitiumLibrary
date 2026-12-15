using System.Net;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetUtilitiesSpecialUseTests
    {
        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("127.0.0.1")]
        [InlineData("10.1.2.3")]
        [InlineData("100.64.1.1")]
        [InlineData("169.254.1.1")]
        [InlineData("172.16.0.1")]
        [InlineData("192.0.0.1")]
        [InlineData("192.0.2.1")]
        [InlineData("192.31.196.1")]
        [InlineData("192.88.99.1")]
        [InlineData("192.168.1.1")]
        [InlineData("198.18.0.1")]
        [InlineData("198.51.100.1")]
        [InlineData("203.0.113.1")]
        [InlineData("224.0.0.1")]
        [InlineData("255.255.255.255")]
        public void SpecialUseIpv4IsPrivate(string address)
        {
            Assert.True(NetUtilities.IsPrivateIPv4(IPAddress.Parse(address)));
        }

        [Theory]
        [InlineData("100.63.255.255")]
        [InlineData("100.128.0.0")]
        [InlineData("172.15.255.255")]
        [InlineData("172.32.0.0")]
        [InlineData("8.8.8.8")]
        [InlineData("1.1.1.1")]
        public void AddressesJustOutsideSpecialUseRangesArePublic(string address)
        {
            Assert.False(NetUtilities.IsPrivateIPv4(IPAddress.Parse(address)));
        }

        [Theory]
        [InlineData("100.64.0.0")]
        [InlineData("100.127.255.255")]
        [InlineData("172.16.0.0")]
        [InlineData("172.31.255.255")]
        public void SpecialUseRangeBoundariesArePrivate(string address)
        {
            Assert.True(NetUtilities.IsPrivateIPv4(IPAddress.Parse(address)));
        }

        [Fact]
        public void DocumentationAndTransitionIpv6AreNotPublic()
        {
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("2001:db8::1")));
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("2001::1")));
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("2001:2::1")));
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("3fff::1")));
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("2002:7f00:1::1")));
            Assert.True(NetUtilities.IsPublicIPv6(IPAddress.Parse("2001:4860:4860::8888")));
        }

        [Fact]
        public void ThreeFfeIsPublicWhileThreeFffIsDocumentation()
        {
            Assert.True(NetUtilities.IsPublicIPv6(IPAddress.Parse("3ffe::1")));
            Assert.False(NetUtilities.IsPublicIPv6(IPAddress.Parse("3fff::1")));
            Assert.False(NetUtilities.IsPrivateIP(IPAddress.Parse("3ffe::1")));
            Assert.True(NetUtilities.IsPrivateIP(IPAddress.Parse("3fff::1")));
        }

        [Fact]
        public void Ipv4MappedPrivateAddressIsPrivate()
        {
            Assert.True(NetUtilities.IsPrivateIP(IPAddress.Parse("::ffff:10.0.0.1")));
            Assert.False(NetUtilities.IsPrivateIP(IPAddress.Parse("::ffff:8.8.8.8")));
        }
    }
}
