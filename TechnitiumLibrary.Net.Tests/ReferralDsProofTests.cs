using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralDsProofTests
    {
        [Fact]
        public void InsecureDelegationMarksAuthorityNsInsecure()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = Referral(ns);

            DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.InsecureDelegation);

            Assert.Equal(DnssecStatus.Insecure, ns.DnssecStatus);
        }

        [Fact]
        public void OptOutMarksAuthorityNsInsecure()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.example.net");
            DnsDatagram response = Referral(ns);

            DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.OptOut);

            Assert.Equal(DnssecStatus.Insecure, ns.DnssecStatus);
        }

        [Fact]
        public void NoDataWithoutNsBitIsBogus()
        {
            DnsResourceRecord ns = SecureNs("child.example.com", "ns.evil.example");
            DnsDatagram response = Referral(ns);

            DnsClientResponseDnssecValidationException ex = Assert.Throws<DnsClientResponseDnssecValidationException>(() =>
                DnsClient.ApplyReferralDsProof(response, "child.example.com", DnssecProofOfNonExistence.NoData));

            Assert.Same(response, ex.Response);
            Assert.Equal(DnssecStatus.Secure, ns.DnssecStatus);
        }

        static DnsResourceRecord SecureNs(string owner, string target)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData(target));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }

        static DnsDatagram Referral(DnsResourceRecord ns)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(ns.Name, DnsResourceRecordType.A, DnsClass.IN)],
                null,
                [ns]);
        }
    }
}
