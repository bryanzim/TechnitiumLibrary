using System;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NegativeCacheAuthenticDataTests
    {
        [Fact]
        public async Task SecureSoaAndDenialProofSetAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Secure), Denial(DnssecStatus.Secure));

            Assert.Equal(DnsResponseCode.NxDomain, cached.RCODE);
            Assert.True(cached.AuthenticData);
        }

        [Fact]
        public async Task InsecureSoaClearsAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Insecure));

            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public async Task IndeterminateSoaClearsAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Indeterminate));

            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public async Task IndeterminateDenialProofClearsAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Secure), Denial(DnssecStatus.Indeterminate));

            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public async Task SoaWithoutDenialClearsAuthenticData()
        {
            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Secure));

            Assert.False(cached.AuthenticData);
        }

        [Fact]
        public void EmptyAuthorityIsNotAuthentic()
        {
            Assert.False(DnsCache.IsNegativeCacheAuthentic(null, null));
            Assert.False(DnsCache.IsNegativeCacheAuthentic(Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>()));
        }

        [Fact]
        public async Task EmptyAuthorityWithoutSoaIsNotCached()
        {
            //RFC 2308 §5: negative responses without SOA SHOULD NOT be cached
            DnsQuestionRecord question = new DnsQuestionRecord("missing.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NxDomain, [question]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(question.Name, question.Type, question.Class)],
                udpPayloadSize: 1232,
                ednsFlags: EDnsHeaderFlags.DNSSEC_OK);

            Assert.Null(await cache.QueryAsync(request));
        }

        [Fact]
        public async Task AnInsecureRrsigDoesNotClearASecureDenial()
        {
            DnsResourceRecord rrsig = Rrsig();
            rrsig.SetDnssecStatus(DnssecStatus.Indeterminate);

            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Secure), Denial(DnssecStatus.Secure), rrsig);

            Assert.True(cached.AuthenticData);
        }

        [Fact]
        public async Task InsecureAuthorityNsClearsAuthenticDataDespiteSecureSoa()
        {
            DnsResourceRecord ns = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.com"));
            ns.SetDnssecStatus(DnssecStatus.Insecure);

            DnsDatagram cached = await CacheAndQueryAsync(Soa(DnssecStatus.Secure), Denial(DnssecStatus.Secure), ns);

            Assert.False(cached.AuthenticData);
        }

        static async Task<DnsDatagram> CacheAndQueryAsync(params DnsResourceRecord[] authority)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("missing.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NxDomain, [question], authority: authority);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(question.Name, question.Type, question.Class)],
                udpPayloadSize: 1232,
                ednsFlags: EDnsHeaderFlags.DNSSEC_OK);

            DnsDatagram cached = await cache.QueryAsync(request);
            Assert.NotNull(cached);
            return cached;
        }

        static DnsResourceRecord Soa(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 300));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Denial(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.NSEC, DnsClass.IN, 300, new DnsNSECRecordData("missing.example.com", new DnsResourceRecordType[] { DnsResourceRecordType.SOA, DnsResourceRecordType.NS }));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Rrsig()
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData data = new DnsRRSIGRecordData(DnsResourceRecordType.SOA, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, now + 3600, now - 60, 1, "example.com", new byte[64]);
            return new DnsResourceRecord("example.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, data);
        }
    }
}
