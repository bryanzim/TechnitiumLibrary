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

        [Theory]
        [InlineData("10.0.0.1")]
        [InlineData("10.255.255.254")]
        [InlineData("172.16.0.1")]
        [InlineData("172.31.255.254")]
        [InlineData("192.168.0.1")]
        [InlineData("169.254.1.1")]
        [InlineData("fe80::1")]
        public void PrivateAndLinkLocalSendersAreTrusted(string address)
        {
            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse(address)));
        }

        [Theory]
        [InlineData("100.64.0.1")]
        [InlineData("100.127.255.254")]
        [InlineData("192.0.2.1")]
        [InlineData("198.51.100.1")]
        [InlineData("203.0.113.1")]
        [InlineData("172.15.0.1")]
        [InlineData("172.32.0.1")]
        [InlineData("192.0.0.1")]
        [InlineData("192.88.99.1")]
        [InlineData("198.18.0.1")]
        [InlineData("0.0.0.0")]
        [InlineData("224.0.0.251")]
        [InlineData("239.255.255.250")]
        [InlineData("255.255.255.255")]
        [InlineData("240.0.0.1")]
        [InlineData("::")]
        [InlineData("ff02::c")]
        [InlineData("fc00::1")]
        [InlineData("2001:db8::1")]
        public void NonRfc1918SendersAreRejected(string address)
        {
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse(address)));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse(address), null, null));
        }

        [Fact]
        public void AnExplicitlyExpectedDeviceIsTrustedOnOtherUnicastSpace()
        {
            IPAddress cgnat = IPAddress.Parse("100.64.0.1");

            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(cgnat, IPAddress.Parse("10.0.0.2"), cgnat));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(cgnat, IPAddress.Parse("10.0.0.2"), IPAddress.Parse("100.64.0.2")));
            Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://100.64.0.1/desc"), cgnat, IPAddress.Parse("10.0.0.2"), cgnat));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://100.64.0.1/desc"), cgnat, IPAddress.Parse("10.0.0.2"), null));

            // Even an expected address must be a usable unicast address.
            IPAddress multicast = IPAddress.Parse("239.255.255.250");
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(multicast, null, multicast));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Any, null, IPAddress.Any));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Broadcast, null, IPAddress.Broadcast));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback, null, IPAddress.Loopback));
        }

        [Fact]
        public void TheLocalInterfaceIsNotTrustedAsAGatewayUnlessExpected()
        {
            IPAddress local = IPAddress.Parse("192.168.1.10");

            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(local, local, null));
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(local, local, IPAddress.Parse("192.168.1.1")));
            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(local, local, local));
            Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Parse("192.168.1.1"), local, null));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new System.Uri("http://192.168.1.10/desc"), local, local, null));
        }

        [Fact]
        public void Loopback3ArgumentTrustFollowsTheTestSeamOnly()
        {
            Assert.False(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback, IPAddress.Loopback, null));

            InternetGatewayDevice.AllowLoopbackSsdpSender = true;
            try
            {
                Assert.True(InternetGatewayDevice.IsTrustedSsdpSender(IPAddress.Loopback, IPAddress.Loopback, null));
            }
            finally
            {
                InternetGatewayDevice.AllowLoopbackSsdpSender = false;
            }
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
