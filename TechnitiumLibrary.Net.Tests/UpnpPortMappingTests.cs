using System.Net;
using System.Xml;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpPortMappingTests
    {
        [Fact]
        public void AMissingDescriptionIsAnEmptyString()
        {
            Assert.Equal("", InternetGatewayDevice.DescriptionOrEmpty(null));
            Assert.Equal("", InternetGatewayDevice.DescriptionOrEmpty(""));
            Assert.Equal("dns", InternetGatewayDevice.DescriptionOrEmpty("dns"));
        }

        [Fact]
        public void AMissingRequiredNodeIsAProtocolErrorNotANullReference()
        {
            XmlDocument doc = new XmlDocument();
            doc.LoadXml("<r><NewLeaseDuration>3600</NewLeaseDuration><Bad>abc</Bad></r>");

            Assert.Equal(3600, InternetGatewayDevice.ParseInt32Node(doc.SelectSingleNode("//NewLeaseDuration/text()"), "NewLeaseDuration"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseInt32Node(doc.SelectSingleNode("//Missing/text()"), "Missing"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseInt32Node(doc.SelectSingleNode("//Bad/text()"), "Bad"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.RequireNodeValue(null, "NewEnabled"));
            Assert.Equal("abc", InternetGatewayDevice.RequireNodeValue(doc.SelectSingleNode("//Bad/text()"), "Bad"));
        }

        [Fact]
        public void AMissingExternalAddressIsRejected()
        {
            Assert.Equal(IPAddress.Parse("203.0.113.8"), InternetGatewayDevice.ParseExternalAddress("203.0.113.8"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseExternalAddress(null));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseExternalAddress("  "));
        }

        [Fact]
        public void APermanentRequestRenewsATemporaryLease()
        {
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(true, true, true, 3600, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Keep, InternetGatewayDevice.DecidePortForward(true, true, true, 0, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(true, true, false, 0, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Refuse, InternetGatewayDevice.DecidePortForward(true, false, true, 0, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(true, false, true, 0, 0, true));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(false, false, false, 0, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(true, true, true, 60, 60, false));
        }
    }
}
