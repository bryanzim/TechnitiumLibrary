using System;
using System.Net;
using System.Net.Http;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpBooleanTests
    {
        [Theory]
        [InlineData("1", true)]
        [InlineData("true", true)]
        [InlineData("YES", true)]
        [InlineData("0", false)]
        [InlineData("false", false)]
        [InlineData("no", false)]
        public void BooleanTokensFollowTheUpnpVocabulary(string text, bool expected)
        {
            Assert.Equal(expected, InternetGatewayDevice.ParseBoolean(text));
        }

        [Fact]
        public void AnUnknownBooleanTokenIsRejected()
        {
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseBoolean("maybe"));
            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.ParseBoolean(null));
        }

        [Fact]
        public void LocationUriMustMatchTheSsdpSenderAddress()
        {
            IPAddress deviceIP = IPAddress.Parse("192.168.1.1");

            Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new Uri("http://192.168.1.1:8080/rootDesc.xml"), deviceIP));
            Assert.True(InternetGatewayDevice.IsTrustedDeviceUri(new Uri("https://192.168.1.1/desc"), deviceIP));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new Uri("http://203.0.113.9/rootDesc.xml"), deviceIP));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new Uri("http://router.local/rootDesc.xml"), deviceIP));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(new Uri("file:///etc/passwd"), deviceIP));
            Assert.False(InternetGatewayDevice.IsTrustedDeviceUri(null, deviceIP));
        }

        [Fact]
        public void DeviceRequestsDoNotFollowRedirects()
        {
            using (HttpClientHandler handler = InternetGatewayDevice.CreateHandler())
            {
                Assert.False(handler.AllowAutoRedirect);
            }
        }
    }
}
