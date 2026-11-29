using System;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsCacheMaxEntriesTests
    {
        [Fact]
        public void DefaultMaximumIsTenThousand()
        {
            Assert.Equal(10000, new DnsCache().MaxEntries);
        }

        [Fact]
        public void NegativeMaximumIsRejected()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new DnsCache().MaxEntries = -1);
        }

        [Fact]
        public void FillingPastTheMaximumKeepsTheCacheBounded()
        {
            DnsCache cache = new DnsCache { MaxEntries = 50 };

            for (int i = 0; i < 500; i++)
            {
                CacheA(cache, "host" + i + ".example.com", 300);
                Assert.True(cache.EntryCount <= 50, "entry count " + cache.EntryCount + " exceeded the cap after insert " + i);
            }

            Assert.True(cache.EntryCount > 1);
        }

        [Fact]
        public async Task NewestEntryIsCachedAfterEviction()
        {
            DnsCache cache = new DnsCache { MaxEntries = 20 };

            for (int i = 0; i < 100; i++)
                CacheA(cache, "host" + i + ".example.com", 300);

            Assert.NotNull(await cache.QueryAsync(Query("host99.example.com")));
        }

        [Fact]
        public void ExpiredEntriesAreDroppedBeforeLiveOnes()
        {
            DnsCache cache = new DnsCache { MaxEntries = 20, MinimumRecordTtl = 0 };

            //TTL 1 records; wait for them to expire, then keep adding live ones
            for (int i = 0; i < 10; i++)
                CacheA(cache, "short" + i + ".example.com", 1);

            for (int i = 0; i < 9; i++)
                CacheA(cache, "live" + i + ".example.com", 3600);

            System.Threading.Thread.Sleep(2200);

            CacheA(cache, "trigger.example.com", 3600);

            //only 10 + 9 + root = 20 existed; the insert had to purge the expired ones rather than evict live ones
            Assert.True(cache.EntryCount <= 11, "expected expired entries to be purged, count=" + cache.EntryCount);
        }

        [Fact]
        public async Task RootHintsSurviveEviction()
        {
            DnsCache cache = new DnsCache { MaxEntries = 10 };

            for (int i = 0; i < 200; i++)
                CacheA(cache, "host" + i + ".example.com", 300);

            DnsQuestionRecord question = new DnsQuestionRecord("nothing-cached.test", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);

            DnsDatagram referral = await cache.QueryAsync(request, findClosestNameServers: true);

            Assert.NotNull(referral);
            Assert.NotEmpty(referral.Authority);
            Assert.Equal(DnsResourceRecordType.NS, referral.Authority[0].Type);
        }

        [Fact]
        public void ScopedEcsVariantsCannotGrowWithoutBound()
        {
            DnsCache cache = new DnsCache { MaxEntries = 30 };

            for (int i = 0; i < 400; i++)
                CacheEcs(cache, "www.example.com", "10." + (i / 250) + "." + (i % 250) + ".0");

            Assert.True(cache.EntryCount <= 30, "entry count " + cache.EntryCount);
        }

        [Fact]
        public void ScopedVariantsAreEvictedBeforeUnscopedEntries()
        {
            DnsCache cache = new DnsCache { MaxEntries = 20 };

            for (int i = 0; i < 5; i++)
                CacheA(cache, "keep" + i + ".example.com", 3600);

            for (int i = 0; i < 100; i++)
                CacheEcs(cache, "www.example.com", "10.0." + i + ".0");

            Assert.True(cache.EntryCount <= 20);

            DnsDatagram kept = cache.QueryAsync(Query("keep0.example.com")).Result;
            Assert.NotNull(kept);
        }

        [Fact]
        public void ZeroMeansUnlimited()
        {
            DnsCache cache = new DnsCache { MaxEntries = 0 };

            for (int i = 0; i < 300; i++)
                CacheA(cache, "host" + i + ".example.com", 300);

            Assert.True(cache.EntryCount >= 300);
        }

        static void CacheA(DnsCache cache, string name, uint ttl)
        {
            DnsQuestionRecord question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], [answer]);

            cache.CacheResponse(response);
        }

        static void CacheEcs(DnsCache cache, string name, string clientAddress)
        {
            DnsQuestionRecord question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [question],
                [answer],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, 24, IPAddress.Parse(clientAddress))]);

            cache.CacheResponse(response);
        }

        static DnsDatagram Query(string name)
        {
            DnsQuestionRecord question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
            return new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
        }
    }
}
