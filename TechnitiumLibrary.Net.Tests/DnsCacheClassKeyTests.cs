using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsCacheClassKeyTests
    {
        [Fact]
        public async Task InternetAndChaosAddressesForTheSameNameStaySeparate()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, DnsClass.IN, "192.0.2.1");
            Cache(cache, DnsClass.CH, "192.0.2.2");

            DnsDatagram internet = await cache.QueryAsync(Request(DnsClass.IN));
            DnsDatagram chaos = await cache.QueryAsync(Request(DnsClass.CH));

            Assert.NotNull(internet);
            Assert.Equal(DnsClass.IN, internet.Answer[0].Class);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)internet.Answer[0].RDATA).Address);

            Assert.NotNull(chaos);
            Assert.Equal(DnsClass.CH, chaos.Answer[0].Class);
            Assert.Equal(IPAddress.Parse("192.0.2.2"), ((DnsARecordData)chaos.Answer[0].RDATA).Address);
        }

        [Fact]
        public async Task RootHintsStayInTheInternetClass()
        {
            DnsCache cache = new DnsCache();
            DnsQuestionRecord internetQuestion = new DnsQuestionRecord("missing.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsQuestionRecord chaosQuestion = new DnsQuestionRecord("missing.example.com", DnsResourceRecordType.A, DnsClass.CH);

            DnsDatagram internet = await cache.QueryAsync(Query(internetQuestion), findClosestNameServers: true);
            DnsDatagram chaos = await cache.QueryAsync(Query(chaosQuestion), findClosestNameServers: true);

            Assert.NotNull(internet);
            Assert.Contains(internet.Authority, record => (record.Type == DnsResourceRecordType.NS) && (record.Class == DnsClass.IN));
            Assert.Null(chaos);
        }

        static void Cache(DnsCache cache, DnsClass dnsClass, string address)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, dnsClass);
            DnsResourceRecord answer = new DnsResourceRecord(question.Name, question.Type, question.Class, 300, new DnsARecordData(IPAddress.Parse(address)));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], [answer]);
            cache.CacheResponse(response);
        }

        static DnsDatagram Request(DnsClass dnsClass)
        {
            return Query(new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, dnsClass));
        }

        static DnsDatagram Query(DnsQuestionRecord question)
        {
            return new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
        }
    }
}
