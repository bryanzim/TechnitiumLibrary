using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DsChildSignedRrsigTests
    {
        [Theory]
        [InlineData("child.example", "child.example")]
        [InlineData("Child.Example", "child.example")]
        public void DsRrsetSignedByTheChildZoneIsSkipped(string ownerName, string signersName)
        {
            Assert.True(DnsClient.IsChildSignedDsRrsig(DnsResourceRecordType.DS, ownerName, signersName));
        }

        [Theory]
        [InlineData("child.example", "example")]
        [InlineData("child.example", "")]
        public void DsRrsetSignedByTheParentZoneIsKept(string ownerName, string signersName)
        {
            Assert.False(DnsClient.IsChildSignedDsRrsig(DnsResourceRecordType.DS, ownerName, signersName));
        }

        [Theory]
        [InlineData(DnsResourceRecordType.DNSKEY)]
        [InlineData(DnsResourceRecordType.SOA)]
        [InlineData(DnsResourceRecordType.A)]
        public void OtherRrsetsMayBeSignedByTheirOwnApexZone(DnsResourceRecordType type)
        {
            Assert.False(DnsClient.IsChildSignedDsRrsig(type, "child.example", "child.example"));
        }
    }
}
