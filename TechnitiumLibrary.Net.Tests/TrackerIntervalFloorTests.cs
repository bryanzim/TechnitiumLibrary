using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TrackerIntervalFloorTests
    {
        [Fact]
        public void FailureReasonIsTruncatedAndControlStripped()
        {
            string huge = new string('A', 400) + "\n\r\0";
            Bencoding failure = new Bencoding(BencodingType.String, huge);
            string formatted = TrackerClient.FormatTrackerFailureReason(failure);
            Assert.True(formatted.Length <= 256);
            Assert.DoesNotContain('\n', formatted);
            Assert.DoesNotContain('\0', formatted);
        }

        [Fact]
        public async Task PrivateTrackerHostsAreRejected()
        {
            await Assert.ThrowsAsync<TrackerClientException>(() => TrackerClient.EnsureTrackerHostAllowedAsync("127.0.0.1"));
            await Assert.ThrowsAsync<TrackerClientException>(() => TrackerClient.EnsureTrackerHostAllowedAsync("10.0.0.1"));
        }
    }
}
