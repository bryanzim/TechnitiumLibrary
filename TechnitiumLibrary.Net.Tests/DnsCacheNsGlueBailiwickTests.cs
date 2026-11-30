using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    // NS glue gets the same bailiwick check as MX/SRV/SVCB glue: glue for a name outside the zone of the server that supplied it is not cached.
    public sealed class DnsCacheNsGlueBailiwickTests
    {
        static DnsResourceRecord A(string name, string address, DnssecStatus status = DnssecStatus.Insecure)
        {
            DnsResourceRecord record = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Ns(string owner, string nameServer)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(nameServer));
        }

        static async Task<DnsDatagram> Query(DnsCache cache, string qname, DnsResourceRecordType type, bool findClosestNameServers = false)
        {
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(qname, type, DnsClass.IN)]);

            return await cache.QueryAsync(request, false, findClosestNameServers);
        }

        static IEnumerable<string> GlueAddresses(DnsDatagram response)
        {
            return response.Additional.Where(r => r.Type == DnsResourceRecordType.A).Select(r => ((DnsARecordData)r.RDATA).Address.ToString());
        }

        static DnsDatagram NsAnswer(string zone, params DnsResourceRecord[] additional)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(zone, DnsResourceRecordType.NS, DnsClass.IN)],
                [Ns(zone, "ns1." + zone), Ns(zone, "ns.victim.net")], additional: additional);
        }

        static DnsDatagram Referral(string qname, string delegatedZone, params DnsResourceRecord[] additional)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(qname, DnsResourceRecordType.A, DnsClass.IN)],
                authority: [Ns(delegatedZone, "ns1." + delegatedZone), Ns(delegatedZone, "ns.victim.net")], additional: additional);
        }

        [Fact]
        public async Task NsAnswerKeepsGlueInsideTheZoneAndDropsOutOfZoneGlue()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(NsAnswer("example.com", A("ns1.example.com", "93.184.216.34"), A("ns.victim.net", "6.6.6.6")));

            DnsDatagram cached = await Query(cache, "example.com", DnsResourceRecordType.NS);

            Assert.Equal(["93.184.216.34"], GlueAddresses(cached));
        }

        [Fact]
        public async Task NsAnswerKeepsSecureOutOfZoneGlue()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(NsAnswer("example.com", A("ns.victim.net", "8.8.8.8", DnssecStatus.Secure)));

            DnsDatagram cached = await Query(cache, "example.com", DnsResourceRecordType.NS);

            Assert.Equal(["8.8.8.8"], GlueAddresses(cached));
        }

        [Fact]
        public async Task NsAnswerUsesTheKnownZoneCutAsTheBailiwick()
        {
            //ns.example.com is outside the owner sub.example.com but inside the zone that served the response
            DnsResourceRecord ns = Ns("sub.example.com", "ns.example.com");
            DnsDatagram Response() => new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("sub.example.com", DnsResourceRecordType.NS, DnsClass.IN)], [ns], additional: [A("ns.example.com", "93.184.216.34")]);

            DnsCache withZoneCut = new DnsCache();
            withZoneCut.CacheResponse(Response(), false, "example.com");
            Assert.Equal(["93.184.216.34"], GlueAddresses(await Query(withZoneCut, "sub.example.com", DnsResourceRecordType.NS)));
        }

        [Fact]
        public async Task ReferralKeepsGlueInsideTheReferringZoneAndDropsOutOfZoneGlue()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Referral("www.example.com", "example.com", A("ns1.example.com", "93.184.216.34"), A("ns.victim.net", "6.6.6.6")), false, "com");

            DnsDatagram cached = await Query(cache, "www.example.com", DnsResourceRecordType.A, true);

            Assert.NotNull(cached);
            Assert.Equal(["93.184.216.34"], GlueAddresses(cached));
        }

        [Fact]
        public async Task ReferralFromTheRootAcceptsGlueForAnyTopLevelServerName()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Referral("www.example.net", "net", A("ns1.net", "93.184.216.34"), A("ns.victim.net", "8.8.8.8")), false, "");

            DnsDatagram cached = await Query(cache, "www.example.net", DnsResourceRecordType.A, true);

            Assert.NotNull(cached);
            Assert.Equal(["8.8.8.8", "93.184.216.34"], GlueAddresses(cached).OrderBy(a => a, System.StringComparer.Ordinal));
        }

        [Fact]
        public async Task ReferralKeepsSecureOutOfZoneGlue()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Referral("www.example.com", "example.com", A("ns.victim.net", "8.8.8.8", DnssecStatus.Secure)), false, "com");

            DnsDatagram cached = await Query(cache, "www.example.com", DnsResourceRecordType.A, true);

            Assert.NotNull(cached);
            Assert.Equal(["8.8.8.8"], GlueAddresses(cached));
        }
    }
}
