using System.Collections.Generic;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DaneTlsaCnameTests
    {
        [Fact]
        public void TlsaAfterACnameIsCollectedAtTheFinalName()
        {
            DnsResourceRecord tlsa = Tlsa("cdn.example", new byte[] { 9, 8, 7 });
            DnsResourceRecord cname = Cname("www.example", "cdn.example", DnssecStatus.Secure);
            IReadOnlyList<DnsTLSARecordData> records = DnsClient.ParseResponseTLSA(Response("www.example", tlsa, cname));

            DnsTLSARecordData found = Assert.Single(records);
            Assert.Equal(new byte[] { 9, 8, 7 }, found.CertificateAssociationData);
        }

        [Fact]
        public void ASecureCnameChainIsFollowedBeforeTlsaIsCollected()
        {
            DnsResourceRecord first = Cname("www.example", "mid.example", DnssecStatus.Secure);
            DnsResourceRecord second = Cname("mid.example", "cdn.example", DnssecStatus.Secure);
            DnsResourceRecord tlsa = Tlsa("cdn.example", new byte[] { 1 });
            DnsResourceRecord ignored = Tlsa("www.example", new byte[] { 2 });

            IReadOnlyList<DnsTLSARecordData> records = DnsClient.ParseResponseTLSA(Response("www.example", ignored, tlsa, second, first));

            DnsTLSARecordData found = Assert.Single(records);
            Assert.Equal(new byte[] { 1 }, found.CertificateAssociationData);
            Assert.Equal("cdn.example", DnsClient.FollowTlsaOwnerName(new DnsResourceRecord[] { first, second }, "www.example"));
        }

        [Fact]
        public void AnInsecureCnameStopsTheChain()
        {
            DnsResourceRecord secure = Cname("www.example", "mid.example", DnssecStatus.Secure);
            DnsResourceRecord insecure = Cname("mid.example", "cdn.example", DnssecStatus.Insecure);
            DnsResourceRecord tlsa = Tlsa("cdn.example", new byte[] { 4, 5 });

            Assert.Equal("mid.example", DnsClient.FollowTlsaOwnerName(new DnsResourceRecord[] { secure, insecure }, "www.example"));
            Assert.Empty(DnsClient.ParseResponseTLSA(Response("www.example", secure, insecure, tlsa)));

            DnsResourceRecord firstHop = Cname("www.example", "cdn.example", DnssecStatus.Bogus);
            Assert.Equal("www.example", DnsClient.FollowTlsaOwnerName(new DnsResourceRecord[] { firstHop }, "www.example"));
            Assert.Empty(DnsClient.ParseResponseTLSA(Response("www.example", firstHop, Tlsa("cdn.example", new byte[] { 1 }))));
        }

        static DnsDatagram Response(string name, params DnsResourceRecord[] answers)
        {
            DnsQuestionRecord question = new DnsQuestionRecord(name, DnsResourceRecordType.TLSA, DnsClass.IN);
            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, answers);
        }

        static DnsResourceRecord Cname(string owner, string target, DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData(target));
            record.SetDnssecStatus(status, true);
            return record;
        }

        static DnsResourceRecord Tlsa(string owner, byte[] association)
        {
            DnsResourceRecord record = new DnsResourceRecord(owner, DnsResourceRecordType.TLSA, DnsClass.IN, 300, new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association));
            record.SetDnssecStatus(DnssecStatus.Secure, true);
            return record;
        }
    }
}
