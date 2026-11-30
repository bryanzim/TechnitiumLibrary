using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NsecWildcardNextCloserTests
    {
        [Fact]
        public void CoveringTheExpandedOwnerDoesNotAuthenticateTheWildcard()
        {
            // *.example.com synthesized a.b.example.com. The next closer name is b.example.com.
            // This NSEC is owned by that next closer name, so the closer name exists. Its span
            // still covers the expanded owner, which must not be treated as the wildcard proof.
            DnsResourceRecord nsec = Nsec("b.example.com", "c.example.com", DnsResourceRecordType.A);

            Assert.True(DnsNSECRecordData.IsDomainCovered("b.example.com", "c.example.com", "a.b.example.com"));
            Assert.False(DnsNSECRecordData.IsDomainCovered("b.example.com", "c.example.com", "b.example.com"));

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { nsec }, "a.b.example.com", DnsResourceRecordType.A, true, "b.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void CoveringTheNextCloserNameAuthenticatesTheWildcard()
        {
            DnsResourceRecord nsec = Nsec("a.example.com", "c.example.com", DnsResourceRecordType.A);

            Assert.True(DnsNSECRecordData.IsDomainCovered("a.example.com", "c.example.com", "b.example.com"));
            Assert.False(DnsDatagram.EndsWithIgnoreCaseAscii("c.example.com", ".b.example.com"));

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { nsec }, "a.b.example.com", DnsResourceRecordType.A, true, "b.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void AnEmptyNonTerminalNextCloserDoesNotAuthenticateTheWildcard()
        {
            // a.example.com → 0.b.example.com shows b.example.com exists as an empty non-terminal.
            DnsResourceRecord nsec = Nsec("a.example.com", "0.b.example.com", DnsResourceRecordType.A);

            Assert.True(DnsNSECRecordData.IsDomainCovered("a.example.com", "0.b.example.com", "b.example.com"));
            Assert.True(DnsDatagram.EndsWithIgnoreCaseAscii("0.b.example.com", ".b.example.com"));
            Assert.False(DnsNSECRecordData.IsDomainCovered("a.example.com", "0.b.example.com", "a.b.example.com"));

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { nsec }, "a.b.example.com", DnsResourceRecordType.A, true, "b.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void AncestorDelegationSpanDoesNotCoverTheNextCloserName()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);

            Assert.True(DnsNSECRecordData.IsDomainCovered("child.example.com", "d.example.com", "a.child.example.com"));

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation }, "a.b.child.example.com", DnsResourceRecordType.A, true, "a.child.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void ALaterAuthoritativeNsecCanStillCoverTheNextCloserName()
        {
            DnsResourceRecord delegation = Nsec("child.example.com", "d.example.com", DnsResourceRecordType.NS);
            DnsResourceRecord apex = Nsec("example.com", "z.example.com", DnsResourceRecordType.SOA, DnsResourceRecordType.NS);

            Assert.True(DnsNSECRecordData.IsDomainCovered("example.com", "z.example.com", "a.child.example.com"));

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { delegation, apex }, "a.b.child.example.com", DnsResourceRecordType.A, true, "a.child.example.com");

            Assert.Equal(DnssecProofOfNonExistence.NxDomain, proof);
        }

        [Fact]
        public void MissingNextCloserNameIsNotAWildcardProof()
        {
            DnsResourceRecord nsec = Nsec("a.example.com", "c.example.com", DnsResourceRecordType.A);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(new DnsResourceRecord[] { nsec }, "a.b.example.com", DnsResourceRecordType.A, true, null);

            Assert.Equal(DnssecProofOfNonExistence.NoProof, proof);
        }

        static DnsResourceRecord Nsec(string owner, string nextDomain, params DnsResourceRecordType[] types)
        {
            DnsNSECRecordData nsec = new DnsNSECRecordData(nextDomain, types);
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NSEC, DnsClass.IN, 60, nsec);
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }
    }
}
