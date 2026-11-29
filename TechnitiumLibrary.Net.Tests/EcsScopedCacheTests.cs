using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class EcsScopedCacheTests
    {
        [Fact]
        public async Task ScopeZeroAnswersStayGlobal()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.55", sourcePrefix: 24, scopePrefix: 0);

            DnsDatagram global = await cache.QueryAsync(Query(null, 0));
            DnsDatagram otherClient = await cache.QueryAsync(Query("198.51.100.8", 24));

            Assert.Equal("192.0.2.10", AddressOf(global));
            Assert.Equal("192.0.2.10", AddressOf(otherClient));
        }

        [Fact]
        public async Task ScopedAnswersAreNotSharedAcrossPrefixes()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.55", sourcePrefix: 32, scopePrefix: 24);
            Cache(cache, "198.51.100.10", "198.51.100.8", sourcePrefix: 32, scopePrefix: 24);

            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.2.200", 32))));
            Assert.Equal("198.51.100.10", AddressOf(await cache.QueryAsync(Query("198.51.100.20", 24))));
            Assert.Null(await cache.QueryAsync(Query(null, 0)));
        }

        [Fact]
        public async Task ABroaderCachedScopeCoversALongerQueryPrefix()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.1", sourcePrefix: 24, scopePrefix: 16);

            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.50.9", 32))));
        }

        [Fact]
        public async Task ANarrowCachedScopeDoesNotCoverABroaderQuery()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.1", sourcePrefix: 32, scopePrefix: 24);

            Assert.Null(await cache.QueryAsync(Query("192.0.2.1", 16)));
            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.2.9", 24))));
        }

        [Fact]
        public async Task AScopedAddressDoesNotHideAGlobalTxt()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.5", sourcePrefix: 32, scopePrefix: 24);
            CacheTxt(cache, "hello", null, 0, 0);

            DnsDatagram txt = await cache.QueryAsync(Query(DnsResourceRecordType.TXT, "192.0.2.40", 32));
            DnsDatagram globalTxt = await cache.QueryAsync(Query(DnsResourceRecordType.TXT, null, 0));

            Assert.Equal("hello", ((DnsTXTRecordData)txt.Answer[0].RDATA).GetText());
            Assert.Equal("hello", ((DnsTXTRecordData)globalTxt.Answer[0].RDATA).GetText());
            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.2.40", 32))));
        }

        [Fact]
        public async Task AShorterPrefixAnswersWhenALongerPrefixLacksTheType()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.10", "192.0.2.5", sourcePrefix: 32, scopePrefix: 24);
            CacheTxt(cache, "from-16", "192.0.2.5", sourcePrefix: 24, scopePrefix: 16);

            DnsDatagram txt = await cache.QueryAsync(Query(DnsResourceRecordType.TXT, "192.0.2.40", 32));

            Assert.Equal("from-16", ((DnsTXTRecordData)txt.Answer[0].RDATA).GetText());
            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.2.40", 32))));
        }

        [Fact]
        public async Task ACoveringScopeIsPreferredOverTheGlobalAnswer()
        {
            DnsCache cache = new DnsCache();
            Cache(cache, "192.0.2.1", "203.0.113.5", sourcePrefix: 24, scopePrefix: 0);
            Cache(cache, "192.0.2.10", "192.0.2.5", sourcePrefix: 32, scopePrefix: 24);

            Assert.Equal("192.0.2.10", AddressOf(await cache.QueryAsync(Query("192.0.2.40", 32))));
            Assert.Equal("192.0.2.1", AddressOf(await cache.QueryAsync(Query("198.51.100.1", 24))));
            Assert.Equal("192.0.2.1", AddressOf(await cache.QueryAsync(Query(null, 0))));
        }

        static void Cache(DnsCache cache, string answerAddress, string clientAddress, byte sourcePrefix, byte scopePrefix)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(question.Name, question.Type, question.Class, 300, new DnsARecordData(IPAddress.Parse(answerAddress)));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [question],
                [answer],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(sourcePrefix, scopePrefix, IPAddress.Parse(clientAddress))]);

            cache.CacheResponse(response);
        }

        static void CacheTxt(DnsCache cache, string text, string clientAddress, byte sourcePrefix, byte scopePrefix)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.TXT, DnsClass.IN);
            DnsResourceRecord answer = new DnsResourceRecord(question.Name, question.Type, question.Class, 300, new DnsTXTRecordData(text));
            DnsDatagram response;

            if (clientAddress is null)
            {
                response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question], [answer]);
            }
            else
            {
                response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                    [question],
                    [answer],
                    udpPayloadSize: 1232,
                    options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(sourcePrefix, scopePrefix, IPAddress.Parse(clientAddress))]);
            }

            cache.CacheResponse(response);
        }

        static DnsDatagram Query(string clientAddress, byte sourcePrefix)
        {
            return Query(DnsResourceRecordType.A, clientAddress, sourcePrefix);
        }

        static DnsDatagram Query(DnsResourceRecordType type, string clientAddress, byte sourcePrefix)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", type, DnsClass.IN);
            if (clientAddress is null)
                return new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);

            return new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [question],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(sourcePrefix, 0, IPAddress.Parse(clientAddress))]);
        }

        static string AddressOf(DnsDatagram response)
        {
            Assert.NotNull(response);
            return ((DnsARecordData)response.Answer[0].RDATA).Address.ToString();
        }
    }
}
