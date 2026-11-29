using System.Collections.Generic;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnssecAdditionalWildcardTests
    {
        [Fact]
        public void WildcardRrSigInAdditionalIsDemotedWithCoveredRecord()
        {
            DnsResourceRecord covered = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));
            covered.SetDnssecStatus(DnssecStatus.Secure);

            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(
                DnsResourceRecordType.A,
                DnssecAlgorithm.ECDSAP256SHA256,
                2,
                60,
                1,
                0,
                12345,
                "example.com",
                new byte[64]);
            DnsResourceRecord sig = new DnsResourceRecord("www.example.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 60, rrsig);
            sig.SetDnssecStatus(DnssecStatus.Secure);

            List<DnsResourceRecord> additional = new List<DnsResourceRecord> { covered, sig };
            DnsClient.DemoteAdditionalWildcardRecords(additional);

            Assert.Equal(DnssecStatus.Indeterminate, covered.DnssecStatus);
            Assert.Equal(DnssecStatus.Indeterminate, sig.DnssecStatus);
        }
    }
}
