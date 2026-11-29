using System;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ValidatedAuthenticDataTests
    {
        [Fact]
        public void SecureAnswersSetAuthenticData()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, [Address(DnssecStatus.Secure)], null, authenticData: false);

            Assert.True(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void AnInsecureAnswerClearsAuthenticData()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, [Address(DnssecStatus.Insecure)], null, authenticData: true);

            Assert.False(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void AnIndeterminateAnswerClearsAuthenticData()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, [Address(DnssecStatus.Indeterminate)], null, authenticData: true);

            Assert.False(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void SecureCnameAndAddressSetAuthenticData()
        {
            bool authentic = DnsClient.IsValidatedResponseAuthentic(
                [Cname(DnssecStatus.Secure), Address(DnssecStatus.Secure)],
                null,
                DnsResponseCode.NoError);

            Assert.True(authentic);
        }

        [Fact]
        public void AnInsecureAddressInACnameChainClearsAuthenticData()
        {
            bool authentic = DnsClient.IsValidatedResponseAuthentic(
                [Cname(DnssecStatus.Secure), Address(DnssecStatus.Insecure)],
                null,
                DnsResponseCode.NoError);

            Assert.False(authentic);
        }

        [Fact]
        public void AnInsecureRrsigDoesNotClearSecureAnswers()
        {
            DnsResourceRecord rrsig = Rrsig();
            rrsig.SetDnssecStatus(DnssecStatus.Indeterminate);

            Assert.True(DnsClient.IsValidatedResponseAuthentic([Address(DnssecStatus.Secure), rrsig], null, DnsResponseCode.NoError));
        }

        [Fact]
        public void SecureSoaAndDenialSetAuthenticData()
        {
            DnsDatagram response = Response(DnsResponseCode.NxDomain, null, [Soa(DnssecStatus.Secure), Denial(DnssecStatus.Secure)], authenticData: false);

            Assert.True(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void AnIndeterminateDenialClearsAuthenticData()
        {
            DnsDatagram response = Response(DnsResponseCode.NoError, null, [Soa(DnssecStatus.Secure), Denial(DnssecStatus.Indeterminate)], authenticData: true);

            Assert.False(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void SoaWithoutADenialProofClearsAuthenticData()
        {
            Assert.False(DnsClient.IsValidatedResponseAuthentic(null, [Soa(DnssecStatus.Secure)], DnsResponseCode.NxDomain));
        }

        [Fact]
        public void AReferralClearsAuthenticData()
        {
            DnsResourceRecord ns = new DnsResourceRecord("child.example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.net"));
            ns.SetDnssecStatus(DnssecStatus.Secure);
            DnsDatagram response = Response(DnsResponseCode.NoError, null, [ns], authenticData: true);

            Assert.False(DnsClient.WithValidatedAuthenticData(response).AuthenticData);
        }

        [Fact]
        public void AnUnvalidatedResolveClearsAuthenticDataAndRecordStatus()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [question], [answer]);

            DnsDatagram unvalidated = DnsClient.AfterUnvalidatedResolve(response);

            Assert.False(unvalidated.AuthenticData);
            Assert.Equal(DnssecStatus.Disabled, unvalidated.Answer[0].DnssecStatus);
        }

        static DnsDatagram Response(DnsResponseCode rcode, DnsResourceRecord[] answer, DnsResourceRecord[] authority, bool authenticData)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, authenticData, false, rcode, [question], answer, authority);
        }

        static DnsResourceRecord Address(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Cname(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("target.example.com"));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Soa(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 300));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Denial(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.NSEC, DnsClass.IN, 300, new DnsNSECRecordData("www.example.com", new DnsResourceRecordType[] { DnsResourceRecordType.A }));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Rrsig()
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, now + 3600, now - 60, 1, "example.com", new byte[64]);
            return new DnsResourceRecord("www.example.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, data);
        }
    }
}
