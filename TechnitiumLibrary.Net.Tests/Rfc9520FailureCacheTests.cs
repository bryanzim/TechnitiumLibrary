using System;
using System.Threading;
using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc9520FailureCacheTests
    {
        [Fact]
        public void FailureRecordTtlStaysInsideTheRfc9520Range()
        {
            DnsCache cache = new DnsCache();

            Assert.Equal(DnsCache.FAILURE_RECORD_TTL_MIN, 1u);
            Assert.Equal(DnsCache.FAILURE_RECORD_TTL_MAX, 300u);
            Assert.Equal(10u, cache.FailureRecordTtl);

            cache.FailureRecordTtl = DnsCache.FAILURE_RECORD_TTL_MIN;
            cache.FailureRecordTtl = DnsCache.FAILURE_RECORD_TTL_MAX;

            Assert.Throws<ArgumentOutOfRangeException>(() => cache.FailureRecordTtl = 0);
            Assert.Throws<ArgumentOutOfRangeException>(() => cache.FailureRecordTtl = DnsCache.FAILURE_RECORD_TTL_MAX + 1);
            Assert.Equal(DnsCache.FAILURE_RECORD_TTL_MAX, cache.FailureRecordTtl);
        }

        [Fact]
        public async Task ServerFailureIsReturnedFromTheFailureCache()
        {
            DnsCache cache = new DnsCache();
            cache.MinimumRecordTtl = 86400;
            cache.FailureRecordTtl = 10;
            DnsQuestionRecord question = new DnsQuestionRecord("failure.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram failure = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.ServerFailure, [question]);

            cache.CacheResponse(failure);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("failure.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram cached = await cache.QueryAsync(request);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.ServerFailure, cached.RCODE);
        }

        [Fact]
        public async Task DnssecBadCacheServesServfailWithAuthorityStripped()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("bad.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord soa = new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300,
                new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 600, 86400, 60));
            DnsDatagram bad = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [soa]);

            DnsCache cache = new DnsCache();
            cache.ServeStaleTtl = 86400;
            cache.CacheResponse(bad, isDnssecBadCache: true);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            DnsDatagram cached = await cache.QueryAsync(request, serveStale: true);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.ServerFailure, cached.RCODE);
            Assert.Empty(cached.Answer);
            Assert.Empty(cached.Authority);
        }

        [Fact]
        public void DnssecBadCacheExpiryUsesZeroServeStaleWindow()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("bad.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord soa = new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300,
                new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 600, 86400, 60));
            DnsDatagram bad = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null, [soa]);
            DnsCache.DnsSpecialCacheRecordData special = new DnsCache.DnsSpecialCacheRecordData(DnsCache.DnsSpecialCacheRecordType.BadCache, bad);

            Assert.Empty(special.Authority);
            Assert.Equal(DnsResponseCode.ServerFailure, special.RCODE);

            // Same serve-stale arguments CacheResponse(isDnssecBadCache: true) uses: serveStaleTtl=0, serveStaleAnswerTtl=0.
            DnsResourceRecord record = new DnsResourceRecord(question.Name, question.Type, question.Class, 0, special);
            record.SetExpiry(0, DnsCache.FAILURE_RECORD_TTL_MAX, 0, 0);

            for (int i = 0; i < 50 && !record.IsStale; i++)
                Thread.Sleep(1);

            Assert.True(record.IsStale);
            Assert.True(record.IsExpired(serveStale: true));
        }

        [Fact]
        public async Task FailureAndBadCacheDoNotOverwriteAUsefulRrset()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("useful.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.50")));
            DnsDatagram useful = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], [answer]);

            DnsCache cache = new DnsCache();
            cache.CacheResponse(useful);

            DnsDatagram failure = new DnsDatagram(2, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.ServerFailure, [question]);
            cache.CacheResponse(failure);

            DnsDatagram bad = new DnsDatagram(3, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], null,
                [new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 600, 86400, 60))]);
            cache.CacheResponse(bad, isDnssecBadCache: true);

            DnsDatagram cached = await cache.QueryAsync(new DnsDatagram(4, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]));

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Single(cached.Answer);
            Assert.Equal(IPAddress.Parse("192.0.2.50"), ((DnsARecordData)cached.Answer[0].RDATA).Address);
        }

        [Fact]
        public async Task ReplacingFailureWithFailureCopiesExtendedDnsErrors()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("ede.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsCache cache = new DnsCache();

            DnsDatagram first = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.ServerFailure, [question]);
            first.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DnssecBogus, "first");
            cache.CacheResponse(first);

            DnsDatagram second = new DnsDatagram(2, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.ServerFailure, [question]);
            second.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "second");
            cache.CacheResponse(second);

            DnsDatagram request = new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question], null, null, null, 1232, EDnsHeaderFlags.None, null);
            DnsDatagram cached = await cache.QueryAsync(request);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.ServerFailure, cached.RCODE);
            Assert.NotNull(cached.EDNS);
            Assert.Contains(cached.EDNS.Options, option =>
                (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR) &&
                (((EDnsExtendedDnsErrorOptionData)option.Data).InfoCode == EDnsExtendedDnsErrorCode.DnssecBogus));
            Assert.Contains(cached.EDNS.Options, option =>
                (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR) &&
                (((EDnsExtendedDnsErrorOptionData)option.Data).InfoCode == EDnsExtendedDnsErrorCode.NoReachableAuthority));
        }
    }
}
