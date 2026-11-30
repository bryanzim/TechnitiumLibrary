using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralDelegationNameTests
    {
        [Fact]
        public void PrefersTheDeepestNsOwnerThatCoversTheQname()
        {
            DnsResourceRecord unrelated = new DnsResourceRecord("evil.com", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns.evil.com"));
            DnsResourceRecord cut = new DnsResourceRecord("signed.com", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns.attacker.net"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.signed.com", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [unrelated, cut]);

            Assert.Equal("signed.com", DnsClient.ReferralDelegationName(response, "www.signed.com"));
            Assert.True(DnsClient.RequiresInsecureDelegationProof(response));
        }

        [Fact]
        public void AStrayDsForAnotherNameStillRequiresAnInsecureDelegationProof()
        {
            DnsResourceRecord cut = new DnsResourceRecord("signed.com", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns.signed.com"));
            DnsResourceRecord strayDs = new DnsResourceRecord("evil.com", DnsResourceRecordType.DS, DnsClass.IN, 60,
                new DnsDSRecordData(1, DnssecAlgorithm.ECDSAP256SHA256, DnssecDigestType.SHA256, new byte[32]));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.signed.com", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [strayDs, cut]);

            Assert.True(DnsClient.RequiresInsecureDelegationProof(response));
        }

        [Fact]
        public void UnrelatedNsOwnersDoNotCoverTheQname()
        {
            Assert.False(DnsClient.NsOwnerCoversQname("evil.com", "www.signed.com"));
            Assert.True(DnsClient.NsOwnerCoversQname("signed.com", "www.signed.com"));
            Assert.True(DnsClient.NsOwnerCoversQname("", "www.signed.com"));
        }
    }
}
