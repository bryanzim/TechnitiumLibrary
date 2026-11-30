using System;
using System.Net;
using System.Net.Http;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpClientNetworkHandlerDestinationFilterTests
    {
        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.1.2.3")]
        [InlineData("192.168.0.1")]
        [InlineData("169.254.169.254")]
        [InlineData("::1")]
        public void FilterRefusesNonPublicAddressesByDefault(string address)
        {
            HttpRequestException ex = Assert.Throws<HttpRequestException>(() =>
                HttpClientNetworkHandler.FilterDestinationAddresses("example.test", [IPAddress.Parse(address)], allowPrivateDestinations: false));

            Assert.Contains("refused", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void FilterKeepsOnlyPublicAddressesFromAMixedSet()
        {
            IPAddress[] filtered = HttpClientNetworkHandler.FilterDestinationAddresses(
                "example.test",
                [IPAddress.Parse("10.0.0.1"), IPAddress.Parse("93.184.216.34"), IPAddress.Parse("127.0.0.1")],
                allowPrivateDestinations: false);

            Assert.Equal([IPAddress.Parse("93.184.216.34")], filtered);
        }

        [Fact]
        public void FilterAllowsNonPublicAddressesWhenOptedIn()
        {
            IPAddress[] addresses = [IPAddress.Loopback, IPAddress.Parse("10.0.0.1")];
            IPAddress[] filtered = HttpClientNetworkHandler.FilterDestinationAddresses("example.test", addresses, allowPrivateDestinations: true);
            Assert.Same(addresses, filtered);
        }

        [Fact]
        public void AllowPrivateDestinationsDefaultsToFalse()
        {
            using HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            Assert.False(handler.AllowPrivateDestinations);
        }
    }
}
