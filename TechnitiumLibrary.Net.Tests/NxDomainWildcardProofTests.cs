using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NxDomainWildcardProofTests
    {
        [Fact]
        public void ValidateWildcardExpansionProofRejectsOptOut()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NxDomain,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            Assert.Throws<DnsClientResponseDnssecValidationException>(() =>
                DnsClient.ValidateWildcardExpansionProof(response, "www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, DnssecProofOfNonExistence.OptOut));
        }

        [Fact]
        public void ValidateWildcardExpansionProofAcceptsNxDomain()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NxDomain,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            DnsClient.ValidateWildcardExpansionProof(response, "www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, DnssecProofOfNonExistence.NxDomain);
        }
    }
}
