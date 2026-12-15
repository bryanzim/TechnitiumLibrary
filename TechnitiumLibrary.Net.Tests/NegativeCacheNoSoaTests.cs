using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 2308 §5: negative responses without an SOA SHOULD NOT be cached.
    public sealed class NegativeCacheNoSoaTests
    {
        [Fact]
        public async Task EmptyNoErrorWithoutAuthorityIsNotCached()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("nodata.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            Assert.Null(await cache.QueryAsync(request));
        }

        [Fact]
        public async Task NodataWithSoaIsStillCached()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("nodata.example.com", DnsResourceRecordType.AAAA, DnsClass.IN);
            DnsResourceRecord soa = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [soa]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            DnsDatagram cached = await cache.QueryAsync(request);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Empty(cached.Answer);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.SOA);
        }

        [Fact]
        public async Task ZoneCutMatchingEmptyNsAnswerIsNotCachedAsNegative()
        {
            //lame/same-zone-cut NS response: empty Answer, Authority NS owner == zoneCut, no SOA
            const string zoneCut = "example.com";
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord ns = new DnsResourceRecord(zoneCut, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.com"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [ns]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response, false, zoneCut);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            Assert.Null(await cache.QueryAsync(request));
        }

        [Fact]
        public async Task ForwarderCnameEndingWithSoaSynthesizesNegativeCacheUnderCnameTarget()
        {
            // RFC 2308: zoneCut null (forwarder), Answer ends in CNAME, Authority SOA for CNAME target zone → NegativeCache under target.
            DnsQuestionRecord question = new DnsQuestionRecord("alias.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord cname = new DnsResourceRecord("alias.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("target.example.com"));
            DnsResourceRecord soa = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 300,
                new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], [cname], [soa]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(response, false, zoneCut: null);

            DnsQuestionRecord targetQuestion = new DnsQuestionRecord("target.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram cached = await cache.QueryAsync(new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [targetQuestion]));

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Empty(cached.Answer);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.SOA);
        }
    }
}
