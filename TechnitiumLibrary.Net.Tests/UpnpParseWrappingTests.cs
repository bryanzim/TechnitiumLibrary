using System.Net;
using System.Net.Sockets;
using System.Xml;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpParseWrappingTests
    {
        static XmlNode TextNode(string value)
        {
            return new XmlDocument().CreateTextNode(value);
        }

        [Theory]
        [InlineData("not an address")]
        [InlineData("999.1.1.1")]
        [InlineData("1.2.3.4.5")]
        [InlineData("<script>")]
        public void InvalidExternalAddressesAreReportedAsInternetGatewayDeviceExceptions(string value)
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseExternalAddress(value));
        }

        [Fact]
        public void ValidAddressesStillParse()
        {
            Assert.Equal(IPAddress.Parse("203.0.113.8"), InternetGatewayDevice.ParseExternalAddress(" 203.0.113.8 "));
            Assert.Equal(IPAddress.Parse("192.168.1.5"), InternetGatewayDevice.ParseIPAddressNode(TextNode("192.168.1.5"), "NewInternalClient"));
            Assert.Equal(IPAddress.Parse("2001:db8::1"), InternetGatewayDevice.ParseIPAddress("2001:db8::1", "NewInternalClient"));
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("host.example")]
        [InlineData("300.0.0.1")]
        public void InvalidInternalClientsAreReportedAsInternetGatewayDeviceExceptions(string value)
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseIPAddressNode(TextNode(value), "NewInternalClient"));
        }

        [Fact]
        public void AMissingAddressNodeIsReportedAsAnInternetGatewayDeviceException()
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseIPAddressNode(null, "NewInternalClient"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseIPAddress(null, "NewInternalClient"));
        }

        [Theory]
        [InlineData("TCP", ProtocolType.Tcp)]
        [InlineData("udp", ProtocolType.Udp)]
        [InlineData(" UDP ", ProtocolType.Udp)]
        public void ValidProtocolsParse(string value, ProtocolType expected)
        {
            Assert.Equal(expected, InternetGatewayDevice.ParseProtocolNode(TextNode(value), "NewProtocol"));
        }

        [Theory]
        [InlineData("")]
        [InlineData("SCTPX")]
        [InlineData("TCP,UDP")]
        [InlineData("99999")]
        public void InvalidProtocolsAreReportedAsInternetGatewayDeviceExceptions(string value)
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseProtocolNode(TextNode(value), "NewProtocol"));
        }

        [Fact]
        public void AMissingProtocolNodeIsReportedAsAnInternetGatewayDeviceException()
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseProtocolNode(null, "NewProtocol"));
        }
    }
}
