using System;
using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class AnswerCacheAuthenticDataTests
    {
        [Fact]
        public async Task SecureCnameWithInsecureAddressClearsAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(DnssecStatus.Secure, DnssecStatus.Insecure);

            Assert.Equal(DnsResourceRecordType.CNAME, cached.Answer[0].Type);
            Assert.Equal(DnsResourceRecordType.A, cached.Answer[1].Type);
            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public async Task SecureCnameAndAddressSetAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(DnssecStatus.Secure, DnssecStatus.Secure);

            Assert.Equal(DnsResourceRecordType.CNAME, cached.Answer[0].Type);
            Assert.Equal(DnsResourceRecordType.A, cached.Answer[1].Type);
            Assert.True(cached.AuthenticData);
        }

        [Fact]
        public async Task AnInsecureRrsigDoesNotClearSecureAnswers()
        {
            DnsResourceRecord cname = Cname(DnssecStatus.Secure);
            DnsResourceRecord address = Address(DnssecStatus.Secure);
            DnsResourceRecord rrsig = Rrsig(address.Name, DnsResourceRecordType.A);
            rrsig.SetDnssecStatus(DnssecStatus.Indeterminate);

            DnsDatagram cached = await CacheAndQueryAsync(cname, address, rrsig, dnssecOk: true);

            Assert.Contains(cached.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
            Assert.True(cached.AuthenticData);
        }

        static Task<DnsDatagram> CacheAndQueryAsync(DnssecStatus cnameStatus, DnssecStatus addressStatus)
        {
            return CacheAndQueryAsync(Cname(cnameStatus), Address(addressStatus), null, false);
        }

        static async Task<DnsDatagram> CacheAndQueryAsync(DnsResourceRecord cname, DnsResourceRecord address, DnsResourceRecord rrsig, bool dnssecOk)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord[] answers = rrsig is null ? [cname, address] : [cname, address, rrsig];
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], answers);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response);

            DnsDatagram request = dnssecOk
                ? new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK)
                : new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);

            DnsDatagram cached = await cache.QueryAsync(request);
            Assert.NotNull(cached);
            return cached;
        }

        static DnsResourceRecord Cname(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("target.example.com"));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Address(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("target.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Rrsig(string name, DnsResourceRecordType typeCovered)
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(typeCovered, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, now + 3600, now - 60, 1, "example.com", new byte[64]);
            return new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 300, data);
        }
    }
}
