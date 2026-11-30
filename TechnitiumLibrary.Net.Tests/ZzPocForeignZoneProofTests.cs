using System;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using Xunit.Abstractions;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZzPocForeignZoneProofTests
    {
        readonly ITestOutputHelper _o;
        public ZzPocForeignZoneProofTests(ITestOutputHelper o) { _o = o; }

        [Fact]
        public void NsecFromUnrelatedZoneProvesNxDomain()
        {
            // last NSEC of attacker zone evil.com: owner zz.evil.com -> next evil.com (apex wrap)
            DnsResourceRecord nsec = new DnsResourceRecord("zz.evil.com", DnsResourceRecordType.NSEC, DnsClass.IN, 60,
                new DnsNSECRecordData("evil.com", new[] { DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG }));

            DnssecProofOfNonExistence p = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec }, "www.victim.com", DnsResourceRecordType.A, false);
            _o.WriteLine("NSEC NXDOMAIN proof for www.victim.com from evil.com NSEC: " + p);
            Assert.Equal(DnssecProofOfNonExistence.NoProof, p);
        }

        [Fact]
        public void NsecFromUnrelatedZoneProvesEmptyNonTerminalNoData()
        {
            DnsResourceRecord nsec = new DnsResourceRecord("a.evil.com", DnsResourceRecordType.NSEC, DnsClass.IN, 60,
                new DnsNSECRecordData("x.victim.com", new[] { DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG }));
            DnsResourceRecord rrsig = new DnsResourceRecord("a.evil.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 60,
                new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.ECDSAP256SHA256, 2, 60, 0, 0, 1, "evil.com", new byte[] { 1 }));

            DnssecProofOfNonExistence p = DnsNSECRecordData.GetValidatedProofOfNonExistence(new[] { nsec, rrsig }, "victim.com", DnsResourceRecordType.DS, false);
            _o.WriteLine("NSEC DS proof for victim.com from evil.com NSEC: " + p);
            Assert.Equal(DnssecProofOfNonExistence.NoProof, p);
        }

        [Fact]
        public async Task Nsec3FromUnrelatedZoneProvesInsecureDelegationForDs()
        {
            byte[] salt = new byte[] { 1, 2, 3 };
            byte[] h = DnsNSEC3RecordData.ComputeHashedOwnerName("victim.com", DnssecNSEC3HashAlgorithm.SHA1, 0, salt);
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, salt, h, new[] { DnsResourceRecordType.NS });
            DnsResourceRecord rec = new DnsResourceRecord(nsec3.ComputeHashedOwnerName("victim.com") + ".evil.com", DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);

            DnssecProofOfNonExistence p = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new[] { rec }, "victim.com", DnsResourceRecordType.DS, false, null, null);
            _o.WriteLine("NSEC3 DS proof for victim.com from evil.com NSEC3: " + p);
            Assert.Equal(DnssecProofOfNonExistence.NoProof, p);
        }

        [Fact]
        public async Task Nsec3FromUnrelatedZoneProvesNxDomain()
        {
            byte[] salt = new byte[] { 1, 2, 3 };
            byte[] h = DnsNSEC3RecordData.ComputeHashedOwnerName("victim.com", DnssecNSEC3HashAlgorithm.SHA1, 0, salt);
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, salt, h, new[] { DnsResourceRecordType.NS, DnsResourceRecordType.SOA });
            DnsResourceRecord rec = new DnsResourceRecord(nsec3.ComputeHashedOwnerName("victim.com") + ".evil.com", DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);

            DnssecProofOfNonExistence p = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new[] { rec }, "www.victim.com", DnsResourceRecordType.A, false, null, null);
            _o.WriteLine("NSEC3 NXDOMAIN proof for www.victim.com from evil.com NSEC3: " + p);
            Assert.Equal(DnssecProofOfNonExistence.NoProof, p);
        }
    }
}
