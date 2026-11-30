using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class BadVersRetryTests
    {
        [Fact]
        public void BadVersRetriesOnceWithoutEdnsWhenDnssecIsOff()
        {
            Assert.True(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.BADVERS, true, false));
            Assert.True(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.FormatError, true, false));
        }

        [Fact]
        public void BadVersDoesNotRetryWhenDnssecRequiresEdnsOrEdnsIsAlreadyOff()
        {
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.BADVERS, true, true));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.FormatError, true, true));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.BADVERS, false, false));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.Refused, true, false));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.ServerFailure, true, false));
        }
    }
}
