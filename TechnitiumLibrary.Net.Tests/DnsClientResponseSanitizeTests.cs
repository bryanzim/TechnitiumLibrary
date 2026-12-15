using TechnitiumLibrary.Net;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // DnsClient answer/authority sanitization strips poisoned / out-of-bailiwick / indeterminate records.
    public sealed class DnsClientResponseSanitizeTests
    {
        [Fact]
        public void SanitizeResponseAnswerForQNameDropsPoisonAnswers()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord cname = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("cdn.example.com"));
            DnsResourceRecord answer = new DnsResourceRecord("cdn.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsResourceRecord poison = new DnsResourceRecord("evil.example.net", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("203.0.113.1")));

            DnsDatagram response = Response(question, [cname, poison, answer]);
            DnsDatagram cleaned = DnsClient.SanitizeResponseAnswerForQName(response);

            Assert.Equal(2, cleaned.Answer.Count);
            Assert.Equal(cname, cleaned.Answer[0]);
            Assert.Equal(answer, cleaned.Answer[1]);
            Assert.DoesNotContain(cleaned.Answer, record => record.Name == "evil.example.net");
        }

        [Fact]
        public void SanitizeResponseAnswerForZoneCutDropsOutOfCutAnswers()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord inCut = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsResourceRecord poison = new DnsResourceRecord("www.other.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("203.0.113.9")));

            DnsDatagram response = Response(question, [inCut, poison]);
            DnsDatagram cleaned = DnsClient.SanitizeResponseAnswerForZoneCut(response, "example.com");

            Assert.Single(cleaned.Answer);
            Assert.Equal(inCut, cleaned.Answer[0]);
        }

        [Fact]
        public void SanitizeResponseAuthorityForZoneCutDropsOutOfCutAuthority()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord inCut = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.com"));
            DnsResourceRecord poison = new DnsResourceRecord("other.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.other.com"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [question], null, [inCut, poison]);

            DnsDatagram cleaned = DnsClient.SanitizeResponseAuthorityForZoneCut(response, "example.com");

            Assert.Single(cleaned.Authority);
            Assert.Equal(inCut, cleaned.Authority[0]);
        }

        [Fact]
        public void SanitizeResponseAdditionalForZoneCutDropsOutOfCutAdditional()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord inCut = new DnsResourceRecord("ns.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.53")));
            DnsResourceRecord poison = new DnsResourceRecord("ns.other.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("203.0.113.53")));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [question], null, null, [inCut, poison]);

            DnsDatagram cleaned = DnsClient.SanitizeResponseAdditionalForZoneCut(response, "example.com");

            Assert.Single(cleaned.Additional);
            Assert.Equal(inCut, cleaned.Additional[0]);
        }

        [Fact]
        public void AdvancedForwardingClientSubnetUsesShadowScopeEqualToSource()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            NetworkAddress subnet = new NetworkAddress(IPAddress.Parse("198.51.100.0"), 24);

            request.SetShadowEDnsClientSubnetOption(subnet, advancedForwardingClientSubnet: true);

            EDnsClientSubnetOptionData shadow = request.GetEDnsClientSubnetOption();
            Assert.NotNull(shadow);
            Assert.True(shadow.AdvancedForwardingClientSubnet);
            Assert.Equal(24, shadow.SourcePrefixLength);
            Assert.Equal(24, shadow.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("198.51.100.0"), shadow.Address);
            Assert.Null(request.GetEDnsClientSubnetOption(noShadow: true));
        }

        [Fact]
        public void SanitizeResponseAnswerForQNameKeepsCoveringDnameAndItsRrsig()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord dname = new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));
            DnsResourceRecord dnameSig = new DnsResourceRecord("example.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 300,
                new DnsRRSIGRecordData(DnsResourceRecordType.DNAME, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 1, "example.com", new byte[] { 1 }));
            DnsResourceRecord poison = new DnsResourceRecord("evil.example.net", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("203.0.113.1")));

            DnsDatagram cleaned = DnsClient.SanitizeResponseAnswerForQName(Response(question, [poison, dname, dnameSig]));

            Assert.Equal(2, cleaned.Answer.Count);
            Assert.Equal(dname, cleaned.Answer[0]);
            Assert.Equal(dnameSig, cleaned.Answer[1]);
            Assert.DoesNotContain(cleaned.Answer, record => record.Name == "evil.example.net");
        }

        [Fact]
        public void SanitizeResponseAnswerForAnyKeepsAllTypesAtQname()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.ANY, DnsClass.IN);
            DnsResourceRecord a = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsResourceRecord txt = new DnsResourceRecord("example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("v=spf1"));
            DnsResourceRecord mx = new DnsResourceRecord("example.com", DnsResourceRecordType.MX, DnsClass.IN, 300, new DnsMXRecordData(10, "mail.example.com"));
            DnsResourceRecord other = new DnsResourceRecord("other.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.9")));

            DnsDatagram cleaned = DnsClient.SanitizeResponseAnswerForQName(Response(question, [a, other, txt, mx]));

            Assert.Equal(3, cleaned.Answer.Count);
            Assert.Contains(cleaned.Answer, r => r.Type == DnsResourceRecordType.A);
            Assert.Contains(cleaned.Answer, r => r.Type == DnsResourceRecordType.TXT);
            Assert.Contains(cleaned.Answer, r => r.Type == DnsResourceRecordType.MX);
            Assert.DoesNotContain(cleaned.Answer, r => r.Name == "other.example.com");
        }

        [Fact]
        public void SanitizeResponseAfterDnssecValidationDropsIndeterminateExceptAuthorityNs()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord secureA = Record("example.com", DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.1")), DnssecStatus.Secure);
            DnsResourceRecord indeterminateA = Record("example.com", DnsResourceRecordType.TXT, new DnsTXTRecordData("poison"), DnssecStatus.Indeterminate);
            DnsResourceRecord indeterminateNs = Record("example.com", DnsResourceRecordType.NS, new DnsNSRecordData("ns.example.com"), DnssecStatus.Indeterminate);
            DnsResourceRecord indeterminateSoa = Record("example.com", DnsResourceRecordType.SOA, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 900, 600, 86400, 300), DnssecStatus.Indeterminate);

            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [question], [secureA, indeterminateA], [indeterminateNs, indeterminateSoa]);

            DnsDatagram cleaned = DnsClient.SanitizeResponseAfterDnssecValidation(response);

            Assert.Single(cleaned.Answer);
            Assert.Equal(secureA, cleaned.Answer[0]);
            Assert.Single(cleaned.Authority);
            Assert.Equal(DnsResourceRecordType.NS, cleaned.Authority[0].Type);
        }

        static DnsDatagram Response(DnsQuestionRecord question, DnsResourceRecord[] answers)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], answers);
        }

        static DnsResourceRecord Record(string name, DnsResourceRecordType type, DnsResourceRecordData data, DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord(name, type, DnsClass.IN, 300, data);
            record.SetDnssecStatus(status);
            return record;
        }
    }
}
