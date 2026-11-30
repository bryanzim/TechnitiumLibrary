using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 2308 §3 / RFC 9077: cached negative Authority SOA/NSEC/RRSIG TTLs use min(SOA TTL, SOA MINIMUM).
    public sealed class NegativeCacheAuthorityTtlTests
    {
        [Fact]
        public async Task CachedNodataAuthorityUsesNegativeTtl()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("missing.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord soa = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 7200, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60));
            DnsResourceRecord nsec = new DnsResourceRecord("missing.example.com", DnsResourceRecordType.NSEC, DnsClass.IN, 7200, new DnsNSECRecordData("next.example.com", [DnsResourceRecordType.AAAA]));
            DnsResourceRecord nsecSig = new DnsResourceRecord("missing.example.com", DnsResourceRecordType.RRSIG, DnsClass.IN, 7200, new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.ECDSAP256SHA256, 2, 7200, 0, 0, 1, "example.com", new byte[64]));
            DnsResourceRecord ns = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 7200, new DnsNSRecordData("ns.example.com"));

            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [soa, nsec, nsecSig, ns]);

            DnsCache cache = new DnsCache();
            cache.MinimumRecordTtl = 1;
            cache.CacheResponse(response);

            DnsDatagram cached = await cache.QueryAsync(new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK));

            Assert.NotNull(cached);
            Assert.Empty(cached.Answer);
            Assert.Equal(60u, Assert.Single(cached.Authority, record => record.Type == DnsResourceRecordType.SOA).OriginalTtlValue);
            Assert.Equal(60u, Assert.Single(cached.Authority, record => record.Type == DnsResourceRecordType.NSEC).OriginalTtlValue);
            Assert.Equal(60u, Assert.Single(cached.Authority, record => (record.Type == DnsResourceRecordType.RRSIG) && (((DnsRRSIGRecordData)record.RDATA).TypeCovered == DnsResourceRecordType.NSEC)).OriginalTtlValue);
            Assert.Equal(3600u, Assert.Single(cached.Authority, record => record.Type == DnsResourceRecordType.NS).OriginalTtlValue); //MaximumRecordTtl; NS is not clamped to MINIMUM
        }

        [Fact]
        public async Task CachedNxDomainAuthorityUsesNegativeTtl()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("gone.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord soa = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 3600, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 120));

            DnsCache cache = new DnsCache();
            cache.MinimumRecordTtl = 1;
            cache.CacheResponse(new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NxDomain, [question], null, [soa]));

            DnsDatagram cached = await cache.QueryAsync(new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]));

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NxDomain, cached.RCODE);
            Assert.Equal(120u, Assert.Single(cached.Authority).OriginalTtlValue);
        }
    }
}
