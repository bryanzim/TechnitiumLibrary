using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NsecForeignZoneTests
    {
        [Fact]
        public void ALastNsecFromAnotherZoneDoesNotProveNxDomain()
        {
            DnsResourceRecord nsec = Nsec("zz.evil.com", "evil.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "www.victim.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnUnsignedCrossBranchNsecDoesNotProveNoData()
        {
            DnsResourceRecord nsec = Nsec("a.evil.com", "x.victim.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "victim.com", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnUnsignedApexCrossBranchNsecDoesNotProveNxDomain()
        {
            DnsResourceRecord nsec = Nsec("evil.com", "z.victim.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "m.victim.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnUnsignedApexCrossBranchNsecDoesNotProveNoData()
        {
            DnsResourceRecord nsec = Nsec("evil.com", "x.victim.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "victim.com", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnUnsignedCrossBranchNsecDoesNotProveNxDomain()
        {
            DnsResourceRecord nsec = Nsec("a.evil.com", "z.victim.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "m.victim.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnInsecureSameZoneNsecDoesNotProveNxDomain()
        {
            DnsResourceRecord nsec = Nsec("example.com", "z.example.com", DnsResourceRecordType.SOA, DnsResourceRecordType.NS);
            nsec.SetDnssecStatus(DnssecStatus.Insecure, force: true);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "www.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnInsecureCutNsecDoesNotProveNxDomainForASiblingName()
        {
            // An insecure delegation NSEC (owner=cut, next=sibling) must not deny a signed sibling.
            DnsResourceRecord nsec = Nsec("insecure.ch", "aaa.ch", DnsResourceRecordType.NS);
            nsec.SetDnssecStatus(DnssecStatus.Insecure, force: true);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "victim.ch", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void AnNsecSignedByAnotherZoneDoesNotProveNoData()
        {
            DnsResourceRecord nsec = Nsec("a.evil.com", "x.victim.com", DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
            DnsResourceRecord rrsig = Rrsig(nsec.Name, "evil.com");

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec, rrsig }, "victim.com", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public void ASameZoneNsecStillProvesNxDomain()
        {
            DnsResourceRecord nsec = Nsec("example.com", "z.example.com", DnsResourceRecordType.SOA, DnsResourceRecordType.NS);
            DnsResourceRecord rrsig = Rrsig(nsec.Name, "example.com");
            rrsig.SetDnssecStatus(DnssecStatus.Secure);

            DnsResourceRecord bogus = Rrsig(nsec.Name, "evil.com");
            bogus.SetDnssecStatus(DnssecStatus.Bogus);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec, rrsig, bogus }, "www.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void ReferralDelegationNameUsesTheNsOwner()
        {
            DnsResourceRecord ns = new DnsResourceRecord("insecure.ch", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns.example.net"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.insecure.ch", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [ns]);

            Assert.Equal("insecure.ch", DnsClient.ReferralDelegationName(response, "www.insecure.ch"));
        }

        [Fact]
        public async Task AnNsec3FromAnotherZoneDoesNotProveInsecureDelegation()
        {
            byte[] salt = new byte[] { 1, 2, 3 };
            byte[] hash = DnsNSEC3RecordData.ComputeHashedOwnerName("victim.com", DnssecNSEC3HashAlgorithm.SHA1, 0, salt);
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, salt, hash, new[] { DnsResourceRecordType.NS });
            DnsResourceRecord record = new DnsResourceRecord(nsec3.ComputeHashedOwnerName("victim.com") + ".evil.com", DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
            record.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new[] { record }, "victim.com", DnsResourceRecordType.DS, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        [Fact]
        public async Task AnNsec3FromAnotherZoneDoesNotProveNxDomain()
        {
            byte[] salt = new byte[] { 1, 2, 3 };
            byte[] hash = DnsNSEC3RecordData.ComputeHashedOwnerName("victim.com", DnssecNSEC3HashAlgorithm.SHA1, 0, salt);
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, salt, hash, new[] { DnsResourceRecordType.NS, DnsResourceRecordType.SOA });
            DnsResourceRecord record = new DnsResourceRecord(nsec3.ComputeHashedOwnerName("victim.com") + ".evil.com", DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
            record.SetDnssecStatus(DnssecStatus.Secure);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new[] { record }, "www.victim.com", DnsResourceRecordType.A, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        static DnsResourceRecord Nsec(string owner, string nextDomain, params DnsResourceRecordType[] types)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NSEC, DnsClass.IN, 60, new DnsNSECRecordData(nextDomain, types));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsResourceRecord Rrsig(string owner, string signer)
        {
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.ECDSAP256SHA256, 2, 60, 0, 0, 1, signer, new byte[] { 1 });
            return new DnsResourceRecord(owner, DnsResourceRecordType.RRSIG, DnsClass.IN, 60, data);
        }
    }
}
