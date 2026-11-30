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

        [Fact]
        public void BlockDecisionIsOnlyMadeForRemotelyResolvingManagers()
        {
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new DefaultProxyServerConnectionManager(), false));
            Assert.False(HttpProxyServer.ShouldBlockLocalDestinations(new DefaultProxyServerConnectionManager(), true));
        }
    }
}
