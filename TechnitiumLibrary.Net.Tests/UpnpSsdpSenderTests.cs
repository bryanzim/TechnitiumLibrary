using System.Net;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpSsdpSenderTests
    {
        [Fact]
        public void PublicSsdpSendersAreRejected()
        {
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse("8.8.8.8")));
            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse("192.168.1.1")));
            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback));
        }

        [Fact]
        public void TrustedDeviceUriRequiresPrivateSender()
        {
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://8.8.8.8/desc"), IPAddress.Parse("8.8.8.8")));
            Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://192.168.1.1/desc"), IPAddress.Parse("192.168.1.1")));
        }
    }
}
