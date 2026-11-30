using System;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NsecAncestorDelegationTests
    {
        [Fact]
        public void AncestorDelegationNsecDoesNotProveNxDomainBelowTheZoneCut()
        {
            // child.example.com is a zone cut (NS, no SOA). Its span covers a.child.example.com
            // and *.child.example.com, but the parent is not authoritative for those names.
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation }, "a.child.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void AncestorDelegationNsecDoesNotProveAnEmptyNonTerminalBelowTheCut()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "a.b.child.example.com", DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation }, "b.child.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NoData, proof);
        }

        [Fact]
        public void AncestorDelegationNsecDoesNotAuthenticateAWildcardExpansionBelowTheCut()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation }, "a.child.example.com", DnsResourceRecordType.A, true, "a.child.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void ALaterNsecStillProvesDenialAfterAnAncestorDelegationSpan()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);
            DnsResourceRecord apex = Nsec("example.com", "z.example.com", DnsResourceRecordType.SOA, DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation, apex }, "a.child.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void AnAuthoritativeNsecStillProvesNxDomain()
        {
            DnsResourceRecord apex = Nsec("example.com", "z.example.com", DnsResourceRecordType.SOA, DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { apex }, "www.example.com", DnsResourceRecordType.A, false);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void DsAtTheDelegationOwnerStillUsesTheAncestorNsec()
        {
            DnsResourceRecord insecure = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);
            DnssecProofOfNonExistence insecureProof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { insecure }, "child.example.com", DnsResourceRecordType.DS, false);
            Assert.Equal(DnssecProofOfNonExistence.InsecureDelegation, insecureProof);

            DnsResourceRecord secure = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS, DnsResourceRecordType.DS);
            DnssecProofOfNonExistence secureProof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { secure }, "child.example.com", DnsResourceRecordType.DS, false);
            Assert.Equal(DnssecProofOfNonExistence.RecordSetExists, secureProof);
        }

        [Fact]
        public void DsBelowTheZoneCutIsNotProvedByTheParentNsec()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation }, "a.child.example.com", DnsResourceRecordType.DS, false);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.InsecureDelegation, proof);
        }

        [Fact]
        public async Task AncestorDelegationNsec3DoesNotProveNxDomainBelowTheZoneCut()
        {
            byte[] childHash = Hash("child.example.com");
            DnsResourceRecord delegation = Nsec3("child.example.com", "example.com", childHash, DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { delegation }, "a.child.example.com", DnsResourceRecordType.A, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public async Task ZoneApexNsec3AtTheCutStillProvesNxDomain()
        {
            // The same span with SOA is the child zone apex, not an ancestor delegation.
            byte[] childHash = Hash("child.example.com");
            DnsResourceRecord apex = Nsec3("child.example.com", "example.com", childHash, DnsResourceRecordType.NS, DnsResourceRecordType.SOA);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { apex }, "a.child.example.com", DnsResourceRecordType.A, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public async Task AncestorDelegationNsec3DoesNotProveAWildcardExpansionBelowTheCut()
        {
            byte[] childHash = Hash("child.example.com");
            DnsResourceRecord delegation = Nsec3("child.example.com", "example.com", childHash, DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { delegation }, "a.child.example.com", DnsResourceRecordType.A, true, "a.child.example.com", "example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public async Task DsAtTheDelegationOwnerStillUsesTheAncestorNsec3()
        {
            byte[] childHash = Hash("child.example.com");
            DnsResourceRecord delegation = Nsec3("child.example.com", "example.com", childHash, DnsResourceRecordType.NS);

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { delegation }, "child.example.com", DnsResourceRecordType.DS, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.InsecureDelegation, proof);
        }

        [Fact]
        public async Task AnotherZonesAncestorSpanCanStillDenyAParentName()
        {
            // www.example.com is not below child.example.com. A delegation NSEC3 whose hash
            // span covers www must still be usable once the apex is the closest encloser.
            byte[] apexHash = Hash("example.com");
            byte[] childHash = Hash("child.example.com");
            DnsResourceRecord apex = Nsec3("example.com", "example.com", NextHash(apexHash), DnsResourceRecordType.SOA, DnsResourceRecordType.NS);
            DnsResourceRecord delegation = Nsec3("child.example.com", "example.com", childHash, DnsResourceRecordType.NS);

            string apexOwner = apex.Name;
            string delegationOwner = delegation.Name;
            string wwwHashName = ((DnsNSEC3RecordData)delegation.RDATA).ComputeHashedOwnerName("www.example.com") + ".example.com";
            string wildcardHashName = ((DnsNSEC3RecordData)delegation.RDATA).ComputeHashedOwnerName("*.example.com") + ".example.com";

            Assert.False(DnsNSECRecordData.IsDomainCovered(apexOwner, Base32NextName(apex), wwwHashName));
            Assert.True(DnsNSECRecordData.IsDomainCovered(delegationOwner, delegationOwner, wwwHashName));
            Assert.False(DnsNSECRecordData.IsDomainCovered(apexOwner, Base32NextName(apex), wildcardHashName));
            Assert.True(DnsNSECRecordData.IsDomainCovered(delegationOwner, delegationOwner, wildcardHashName));

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(new DnsResourceRecord[] { apex, delegation }, "www.example.com", DnsResourceRecordType.A, false, null, null);

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        static DnsResourceRecord Nsec(string owner, string nextDomain, params DnsResourceRecordType[] types)
        {
            DnsNSECRecordData nsec = new DnsNSECRecordData(nextDomain, types);
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NSEC, DnsClass.IN, 60, nsec);
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsResourceRecord Nsec3(string ownerName, string zone, byte[] nextHash, params DnsResourceRecordType[] types)
        {
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, Array.Empty<byte>(), nextHash, types);
            DnsResourceRecord record = new DnsResourceRecord(nsec3.ComputeHashedOwnerName(ownerName) + "." + zone, DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static byte[] Hash(string name)
        {
            return DnsNSEC3RecordData.ComputeHashedOwnerName(name, DnssecNSEC3HashAlgorithm.SHA1, 0, Array.Empty<byte>());
        }

        static byte[] NextHash(byte[] hash)
        {
            byte[] next = (byte[])hash.Clone();

            for (int i = next.Length - 1; i >= 0; i--)
            {
                next[i]++;
                if (next[i] != 0)
                    break;
            }

            return next;
        }

        static string Base32NextName(DnsResourceRecord record)
        {
            DnsNSEC3RecordData nsec3 = (DnsNSEC3RecordData)record.RDATA;
            int dot = record.Name.IndexOf('.');
            string zone = dot < 0 ? "" : record.Name.Substring(dot);
            return nsec3.NextHashedOwnerName + zone;
        }
    }
}
