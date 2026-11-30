using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpTrackerLimitTests
    {
        [Fact]
        public void AnnounceResponsesAreCappedAtEightMegabytes()
        {
            Assert.Equal(8 * 1024 * 1024, HttpTrackerClient.MaxAnnounceResponseLength);
            Assert.Equal(2000, HttpTrackerClient.MaxPeers);
        }
    }
}
