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
        }

        [Fact]
        public void LoopbackSendersAreRejectedByDefault()
        {
            Assert.False(InternetGatewayDevice.AllowLoopbackSsdpSender);
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse("127.0.0.2")));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.IPv6Loopback));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback.MapToIPv6()));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://127.0.0.1/desc"), IPAddress.Loopback));
        }

        [Fact]
        public void LoopbackIsAcceptedOnlyWhileTheTestSeamIsEnabled()
        {
            InternetGatewayDevice.AllowLoopbackSsdpSender = true;
            try
            {
                Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback));
                Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://127.0.0.1/desc"), IPAddress.Loopback));
            }
            finally
            {
                InternetGatewayDevice.AllowLoopbackSsdpSender = false;
            }
        }

        [Fact]
        public void TrustedDeviceUriRequiresPrivateSender()
        {
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://8.8.8.8/desc"), IPAddress.Parse("8.8.8.8")));
            Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://192.168.1.1/desc"), IPAddress.Parse("192.168.1.1")));
        }
    }
}
