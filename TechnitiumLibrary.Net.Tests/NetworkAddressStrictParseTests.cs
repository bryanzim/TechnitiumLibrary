using System;
using System.IO;
using System.Net;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetworkAddressStrictParseTests
    {
        [Theory]
        [InlineData("10/8")]
        [InlineData("10.1/16")]
        [InlineData("127.1/8")]
        [InlineData("10.0.0/24")]
        [InlineData("0x7f.0.0.1/8")]
        [InlineData("2130706433/8")]
        [InlineData("010.0.0.1.2/8")]
        [InlineData("1.2.3.256/32")]
        [InlineData("1.2.3.4./32")]
        [InlineData("1.2..4/32")]
        [InlineData("1.2.3.0004/32")]
        public void IPv4ShorthandIsRejected(string value)
        {
            Assert.False(NetworkAddress.TryParse(value, out _));
            Assert.Throws<FormatException>(() => NetworkAddress.Parse(value));
        }

        [Theory]
        [InlineData("010.0.0.0/8")]
        [InlineData("10.00.0.0/8")]
        [InlineData("10.0.0.01/32")]
        [InlineData("10.0.0.0/-0")]
        [InlineData("10.0.0.0/+8")]
        [InlineData("10.0.0.0/ 8")]
        [InlineData("10.0.0.0/8 ")]
        public void LeadingZeroOctetsAndSignedOrPaddedPrefixesAreRejected(string value)
        {
            Assert.False(NetworkAddress.TryParse(value, out _));
            Assert.Throws<FormatException>(() => NetworkAddress.Parse(value));
        }

        [Theory]
        [InlineData("10.0.0.0/8", "10.0.0.0", 8)]
        [InlineData("10.0.0.0/08", "10.0.0.0", 8)]
        [InlineData("192.168.1.77", "192.168.1.77", 32)]
        [InlineData("0.0.0.0/0", "0.0.0.0", 0)]
        [InlineData("2001:db8::/32", "2001:db8::", 32)]
        public void FullAddressesStillParse(string value, string expectedAddress, int expectedPrefix)
        {
            Assert.True(NetworkAddress.TryParse(value, out NetworkAddress network));
            Assert.Equal(IPAddress.Parse(expectedAddress), network.Address);
            Assert.Equal(expectedPrefix, network.PrefixLength);
        }

        [Theory]
        [InlineData("::ffff:10.0.0.0/64")]
        [InlineData("::ffff:10.0.0.0/95")]
        [InlineData("::ffff:0.0.0.0/0")]
        public void MappedIPv6PrefixShorterThan96IsRejected(string value)
        {
            Assert.False(NetworkAddress.TryParse(value, out _));
        }

        [Theory]
        [InlineData("::ffff:010.0.0.1")]
        [InlineData("::ffff:010.0.0.1/128")]
        [InlineData("::ffff:10.00.0.1/128")]
        [InlineData("::ffff:10.0.0.0001/128")]
        [InlineData("::ffff:10.0.0/104")]
        [InlineData("[::1]")]
        [InlineData("[::1]/128")]
        [InlineData("::1]")]
        [InlineData("fe80::1%5")]
        [InlineData("fe80::1%5/64")]
        [InlineData("fe80::1%eth0")]
        public void MappedDottedLeadingZeroBracketsAndScopeAreRejected(string value)
        {
            Assert.False(NetworkAddress.TryParse(value, out _));
            Assert.Throws<FormatException>(() => NetworkAddress.Parse(value));
        }

        [Fact]
        public void MappedDottedTailWithoutLeadingZerosStillParses()
        {
            Assert.True(NetworkAddress.TryParse("::ffff:10.0.0.1", out NetworkAddress network));
            Assert.Equal(IPAddress.Parse("10.0.0.1"), network.Address);
            Assert.Equal(32, network.PrefixLength);
        }

        [Fact]
        public void MappedIPv6PrefixAtLeast96StillMapsToIPv4()
        {
            Assert.True(NetworkAddress.TryParse("::ffff:10.0.0.0/104", out NetworkAddress network));
            Assert.Equal(IPAddress.Parse("10.0.0.0"), network.Address);
            Assert.Equal(8, network.PrefixLength);
            Assert.True(network.Contains(IPAddress.Parse("10.9.9.9")));
            Assert.False(network.Contains(IPAddress.Parse("11.0.0.1")));
        }

        [Fact]
        public void ConstructorRejectsAShortMappedPrefix()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkAddress(IPAddress.Parse("::ffff:10.0.0.0"), 64));
            Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkAddress(IPAddress.Parse("::ffff:10.0.0.0"), 0));

            NetworkAddress ok = new NetworkAddress(IPAddress.Parse("::ffff:10.0.0.0"), 96);
            Assert.Equal(0, ok.PrefixLength);
        }

        [Fact]
        public void ReadFromReportsAShortMappedPrefixAsInvalidData()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                IPAddress.Parse("::ffff:10.0.0.0").WriteTo(stream);
                stream.WriteByte(64);
                stream.Position = 0;

                Assert.Throws<InvalidDataException>(() => NetworkAddress.ReadFrom(stream));
            }
        }
    }
}
