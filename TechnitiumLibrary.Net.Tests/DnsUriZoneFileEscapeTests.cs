using System;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsUriZoneFileEscapeTests
    {
        [Fact]
        public void ZoneFileTargetEscapesQuotesAndBackslashes()
        {
            DnsURIRecordData record = new DnsURIRecordData(10, 1, new Uri("https://example.com/a\"b\\c"));

            Assert.Equal("10 1 \"https://example.com/a\\\"b\\\\c\"", record.ToZoneFileEntry());
        }
    }
}
