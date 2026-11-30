using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ChildApexDsProofTests
    {
        [Fact]
        public void AChildApexNsecDoesNotProveDsAbsence()
        {
            DnsResourceRecord nsec = new DnsResourceRecord("child.example", DnsResourceRecordType.NSEC, DnsClass.IN, 60,
                new DnsNSECRecordData("next.example", new[] { DnsResourceRecordType.NS, DnsResourceRecordType.SOA, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG }));
            nsec.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "child.example", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnAncestorDelegationNsecStillProvesInsecureDelegation()
        {
            DnsResourceRecord nsec = new DnsResourceRecord("child.example", DnsResourceRecordType.NSEC, DnsClass.IN, 60,
                new DnsNSECRecordData("next.example", new[] { DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG }));
            nsec.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "child.example", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.InsecureDelegation, proof);
        }
    }
}
