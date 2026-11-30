using System;
using System.IO;
using System.Net;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class InterfaceEndPointScopeTests
    {
        [Fact]
        public void NumericScopeIdIsParsedAsUnsigned32()
        {
            Assert.True(InterfaceEndPoint.TryParse("[fe80::1%11]:53", out InterfaceEndPoint ep));
            Assert.Equal(11, ep.Address.ScopeId);
            Assert.Null(ep.InterfaceName);

            Assert.True(InterfaceEndPoint.TryParse("[fe80::1%4294967295]:53", out ep));
            Assert.Equal(uint.MaxValue, ep.Address.ScopeId);
        }

        [Theory]
        [InlineData("[fe80::1%4294967296]:53")]
        [InlineData("[fe80::1%99999999999999999999]:53")]
        public void OutOfRangeScopeIdIsAParseFailure(string value)
        {
            Assert.False(InterfaceEndPoint.TryParse(value, out InterfaceEndPoint ep));
            Assert.Null(ep);
            Assert.Throws<FormatException>(() => InterfaceEndPoint.Parse(value));
        }

        [Fact]
        public void NonNumericInterfaceNameIsStillAccepted()
        {
            Assert.True(InterfaceEndPoint.TryParse("[fe80::1%eth1]:53", out InterfaceEndPoint ep));
            Assert.Equal("eth1", ep.InterfaceName);
            Assert.Equal(0, ep.Address.ScopeId);
        }

        [Fact]
        public void ReadFromRejectsOutOfRangeScopeIdForIpv6()
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(ms);
                bW.Write((byte)5);
                bW.Write(IPAddress.Parse("fe80::1").GetAddressBytes());
                bW.Write((ushort)53);
                bW.Write((byte)10);
                bW.Write(System.Text.Encoding.ASCII.GetBytes("4294967296"));
                bW.Flush();
                ms.Position = 0;

                Assert.ThrowsAny<ArgumentException>(() => EndPointExtensions.ReadFrom(new BinaryReader(ms)));
            }
        }
    }
}
