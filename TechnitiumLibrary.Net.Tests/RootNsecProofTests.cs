using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RootNsecProofTests
    {
        [Fact]
        public void ARootSignedNsecProvesNxDomainForAMissingTld()
        {
            // Root span "" → "fr" covers both the missing name "foo" and the root wildcard "*".
            DnsResourceRecord nsec = Nsec("", "fr", DnsResourceRecordType.NS, DnsResourceRecordType.SOA, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
            DnsResourceRecord rrsig = Rrsig(nsec.Name, "");
            rrsig.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec, rrsig }, "foo", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void ARootSignedNsecUsesTwoSpansForNameAndWildcard()
        {
            DnsResourceRecord nameSpan = Nsec("fo", "fr", DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
            DnsResourceRecord nameSig = Rrsig(nameSpan.Name, "");
            nameSig.SetDnssecStatus(DnssecStatus.Secure);

            DnsResourceRecord wildcardSpan = Nsec("", "aaa", DnsResourceRecordType.NS, DnsResourceRecordType.SOA, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
            DnsResourceRecord wildcardSig = Rrsig(wildcardSpan.Name, "");
            wildcardSig.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nameSpan, nameSig, wildcardSpan, wildcardSig }, "foo", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void AnEmptySignerIsTreatedAsTheRootZone()
        {
            // Without treating SignersName "" as the root, a Secure root RRSIG is skipped and the proof fails.
            DnsResourceRecord nsec = Nsec("", "zzz", DnsResourceRecordType.NS, DnsResourceRecordType.SOA, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
            DnsResourceRecord rrsig = Rrsig(nsec.Name, "");
            rrsig.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec, rrsig }, "example", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        static DnsResourceRecord Nsec(string owner, string nextDomain, params DnsResourceRecordType[] types)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NSEC, DnsClass.IN, 60, new DnsNSECRecordData(nextDomain, types));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsResourceRecord Rrsig(string owner, string signer)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.RRSIG, DnsClass.IN, 60,
                new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.ECDSAP256SHA256, 2, 60, 0, 0, 1, signer, new byte[] { 1 }));
        }
    }
}
