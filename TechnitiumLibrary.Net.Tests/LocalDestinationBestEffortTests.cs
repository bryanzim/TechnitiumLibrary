using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Pins the documented limits of the name-based check: it never resolves, so remotely resolving upstreams must enforce egress policy themselves.
    public sealed class LocalDestinationBestEffortTests
    {
        [Theory]
        [InlineData("rebind.example.com")]
        [InlineData("hidden.onion")]
        [InlineData("public-looking.example.net")]
        public void NameOnlyCheckDoesNotFlagNamesOutsideTheDenylist(string host)
        {
            Assert.False(HttpProxyServer.IsLocalDestination(new DomainEndPoint(host, 443)));
        }

        [Theory]
        [InlineData("localhost")]
        [InlineData("db.internal")]
        [InlineData("printer.lan")]
        [InlineData("metadata.google.internal")]
        public void NameOnlyCheckFlagsKnownLocalNames(string host)
        {
            Assert.True(HttpProxyServer.IsLocalDestination(new DomainEndPoint(host, 443)));
        }

        [Theory]
        [InlineData("10.0.0.5.nip.io")]
        [InlineData("169.254.169.254.xip.io")]
        [InlineData("app.169.254.169.254.nip.io")]
        [InlineData("127.0.0.1.sslip.io")]
        [InlineData("192.168.1.1.nip.io")]
        [InlineData("10-0-0-5.sslip.io")]
        [InlineData("app-127-0-0-1.nip.io")]
        [InlineData("169-254-169-254.sslip.io")]
        [InlineData("fe80--1.sslip.io")]
        [InlineData("--1.sslip.io")]
        [InlineData("0-0-0-0-0-0-0-1.sslip.io")]
        [InlineData("foo.localhost")]
        [InlineData("host.home.arpa")]
        [InlineData("host.local")]
        [InlineData("api.default.svc")]
        [InlineData("5.0.0.10.in-addr.arpa")]
        public void NameOnlyCheckFlagsWildcardDnsAndLocalZoneAliases(string host)
        {
            Assert.True(HttpProxyServer.IsLocalDestination(new DomainEndPoint(host, 80)));
        }

        [Theory]
        [InlineData("::1")]
        [InlineData("2130706433")]
        [InlineData("0x7f.0.0.1")]
        [InlineData("127.0.0.1")]
        public void NameOnlyCheckFlagsIpLiteralForms(string host)
        {
            Assert.True(IPAddress.TryParse(host, out IPAddress address));
            Assert.True(HttpProxyServer.IsLocalDestination(new IPEndPoint(address, 80)));
        }

        [Theory]
        [InlineData("8.8.8.8.nip.io")]
        [InlineData("1.1.1.1.sslip.io")]
        [InlineData("8-8-8-8.sslip.io")]
        [InlineData("2001-4860-4860--8888.sslip.io")]
        [InlineData("10.0.0.nip.io")]
        [InlineData("10.0.0.256.nip.io")]
        [InlineData("a10.0.0.5.nip.io")]
        [InlineData("1234.0.0.5.example.com")]
        [InlineData("exampleonionaddress1234567890abcdefghijklmnopqrstuvwxyz.onion")]
        [InlineData("www.example.com")]
        public void NameOnlyCheckDoesNotFlagPublicEncodingsOrOnion(string host)
        {
            Assert.False(HttpProxyServer.IsLocalDestination(new DomainEndPoint(host, 80)));
        }

        [Fact]
        public void BlockDecisionIsOnlyMadeForRemotelyResolvingManagers()
        {
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new DefaultProxyServerConnectionManager(), false));
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new DefaultProxyServerConnectionManager(), true));
        }
    }
}
