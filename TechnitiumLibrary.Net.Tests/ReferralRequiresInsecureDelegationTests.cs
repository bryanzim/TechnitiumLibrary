using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralRequiresInsecureDelegationTests
    {
        [Fact]
        public void EmptyAnswerWithAuthorityNsRequiresInsecureDelegationProof()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [Ns("child.example.com", "ns.example.net")]);

            Assert.True(DnsClient.RequiresInsecureDelegationProof(response));
        }

        [Fact]
        public void SignedCutWithDsDoesNotRequireInsecureDelegationProof()
        {
            DnsResourceRecord ns = Ns("child.example.com", "ns.example.net");
            DnsResourceRecord ds = new DnsResourceRecord("child.example.com", DnsResourceRecordType.DS, DnsClass.IN, 60,
                new DnsDSRecordData(12345, DnssecAlgorithm.RSASHA256, DnssecDigestType.SHA256, new byte[32]));

            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("child.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [ns, ds]);

            Assert.False(DnsClient.RequiresInsecureDelegationProof(response));
        }

        [Fact]
        public void PositiveAnswerWithAuthorityNsDoesNotRequireInsecureDelegationProof()
        {
            DnsResourceRecord answer = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(System.Net.IPAddress.Parse("203.0.113.9")));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                [answer],
                [Ns("example.com", "ns.example.net")]);

            Assert.False(DnsClient.RequiresInsecureDelegationProof(response));
        }

        static DnsResourceRecord Ns(string owner, string target)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData(target));
        }
    }
}
