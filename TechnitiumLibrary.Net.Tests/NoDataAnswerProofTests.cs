using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NoDataAnswerProofTests
    {
        [Fact]
        public void NoErrorAnswerWithSoaAndNsecIsNotTreatedAsNoData()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(question.Name, question.Type, question.Class, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsResourceRecord nsec = Nsec(question.Name, DnsResourceRecordType.A, DnsResourceRecordType.RRSIG, DnsResourceRecordType.NSEC);
            DnsDatagram response = Response(question, [answer], [Soa(), nsec]);

            DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(response.Authority, question.Name, question.Type, false);

            Assert.Equal(DnssecProofOfNonExistence.RecordSetExists, proof);
            Assert.NotEqual(DnssecProofOfNonExistence.NoData, proof);
            Assert.False(DnsClient.ResponseRequiresNoDataProof(response));
            Assert.Throws<DnsClientResponseDnssecValidationException>(() => DnsClient.ValidateNoDataProof(response, question.Name, question.Type, question.Class, proof));
            DnsClient.ValidateNoDataProofIfRequired(response, proof);
        }

        [Fact]
        public void CnameWithoutATargetStillRequiresNoDataProof()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord cname = new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, 300, new DnsCNAMERecordData("target.example.com"));
            DnsDatagram response = Response(question, [cname], [Soa()]);

            Assert.True(DnsClient.ResponseRequiresNoDataProof(response));
            DnsClient.ValidateNoDataProofIfRequired(response, DnssecProofOfNonExistence.NoData);
        }

        [Fact]
        public void CompletedCnameChainIsNotNoData()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord cname = new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, 300, new DnsCNAMERecordData("target.example.com"));
            DnsResourceRecord address = new DnsResourceRecord("target.example.com", DnsResourceRecordType.A, question.Class, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram response = Response(question, [cname, address], [Soa(), Nsec(question.Name, DnsResourceRecordType.A)]);

            Assert.False(DnsClient.ResponseRequiresNoDataProof(response));
            DnsClient.ValidateNoDataProofIfRequired(response, DnssecProofOfNonExistence.RecordSetExists);
        }

        [Fact]
        public void AnyQueryWithAnswerDataIsNotNoData()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.ANY, DnsClass.IN);
            DnsResourceRecord address = new DnsResourceRecord(question.Name, DnsResourceRecordType.A, question.Class, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram response = Response(question, [address], [Soa()]);

            Assert.False(DnsClient.ResponseRequiresNoDataProof(response));
            DnsClient.ValidateNoDataProofIfRequired(response, DnssecProofOfNonExistence.RecordSetExists);
        }

        [Fact]
        public void EmptyNoErrorAnswerRequiresNoDataProof()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram response = Response(question, null, [Soa()]);

            Assert.True(DnsClient.ResponseRequiresNoDataProof(response));
        }

        static DnsDatagram Response(DnsQuestionRecord question, DnsResourceRecord[] answer, DnsResourceRecord[] authority)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], answer, authority);
        }

        static DnsResourceRecord Soa()
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 300));
        }

        static DnsResourceRecord Nsec(string name, params DnsResourceRecordType[] types)
        {
            DnsResourceRecord record = new DnsResourceRecord(name, DnsResourceRecordType.NSEC, DnsClass.IN, 300, new DnsNSECRecordData("zzzz.example.com", types));
            record.SetDnssecStatus(DnssecStatus.Secure);
            return record;
        }
    }
}
