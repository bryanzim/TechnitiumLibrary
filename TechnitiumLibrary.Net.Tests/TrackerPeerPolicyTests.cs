using System;
using System.Net;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TrackerPeerPolicyTests
    {
        [Theory]
        [InlineData("127.0.0.1", 6881)]
        [InlineData("0.0.0.0", 6881)]
        [InlineData("10.0.0.1", 6881)]
        [InlineData("169.254.1.1", 6881)]
        [InlineData("224.0.0.1", 6881)]
        [InlineData("255.255.255.255", 6881)]
        [InlineData("8.8.8.8", 0)]
        public void DiscardedPeersAreRejected(string address, int port)
        {
            Assert.True(TrackerClient.IsDiscardedPeer(IPAddress.Parse(address), port));
        }

        [Fact]
        public void PublicPeersAreAccepted()
        {
            Assert.False(TrackerClient.IsDiscardedPeer(IPAddress.Parse("8.8.8.8"), 6881));
        }

        [Fact]
        public void AnnounceIntervalIsClampedToSaneRange()
        {
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, TrackerClient.ClampInterval(0));
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, TrackerClient.ClampInterval(1));
            Assert.Equal(1800, TrackerClient.ClampInterval(1800));
            Assert.Equal(TrackerClient.MaxAnnounceIntervalSeconds, TrackerClient.ClampInterval(int.MaxValue));
            Assert.Equal(TrackerClient.MaxAnnounceIntervalSeconds, TrackerClient.ClampInterval(long.MaxValue));
        }

        [Fact]
        public void TrackerUriRejectsLoopbackAndPrivateLiterals()
        {
            Assert.False(TrackerClient.IsAllowedTrackerUri(new Uri("http://127.0.0.1:6969/announce")));
            Assert.False(TrackerClient.IsAllowedTrackerUri(new Uri("udp://10.0.0.1:6969/announce")));
            Assert.False(TrackerClient.IsAllowedTrackerUri(new Uri("http://localhost/announce")));
            Assert.True(TrackerClient.IsAllowedTrackerUri(new Uri("http://tracker.example/announce")));
        }
    }
}
