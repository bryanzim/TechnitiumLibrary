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

        [Fact]
        public void RrsigTypeCoveredMismatchIsNotEligibleForTheRrset()
        {
            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(DnsResourceRecordType.AAAA, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 1, "example.com", new byte[] { 1 });

            Assert.False(DnsClient.IsRrsigEligibleForRrset(rrsig, "example.com", DnsResourceRecordType.A));
            Assert.True(DnsClient.IsRrsigEligibleForRrset(rrsig, "example.com", DnsResourceRecordType.AAAA));
        }

        [Fact]
        public void RrsigSignerOutsideTheOwnerZoneIsNotEligible()
        {
            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 1, "other.example", new byte[] { 1 });

            Assert.False(DnsClient.IsRrsigEligibleForRrset(rrsig, "www.example.com", DnsResourceRecordType.A));
            Assert.True(DnsClient.IsRrsigEligibleForRrset(
                new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 1, "example.com", new byte[] { 1 }),
                "www.example.com",
                DnsResourceRecordType.A));
        }

        [Fact]
        public void RrsigLabelsLessThanSignersNameIsNotEligible()
        {
            // RFC 4035 §5.3.1: Labels must not be less than the label count of Signer's Name.
            Assert.Equal(2, DnsRRSIGRecordData.GetLabelCount("example.com"));

            DnsRRSIGRecordData tooFewLabels = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 1, 300, 2000000000u, 1700000000u, 1, "example.com", new byte[] { 1 });
            Assert.False(DnsClient.IsRrsigEligibleForRrset(tooFewLabels, "www.example.com", DnsResourceRecordType.A));

            DnsRRSIGRecordData matchingLabels = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 1, "example.com", new byte[] { 1 });
            Assert.True(DnsClient.IsRrsigEligibleForRrset(matchingLabels, "www.example.com", DnsResourceRecordType.A));
        }
    }
}
