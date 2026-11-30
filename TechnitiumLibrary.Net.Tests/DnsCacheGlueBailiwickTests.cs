using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsCacheGlueBailiwickTests
    {
        static DnsResourceRecord A(string name, string address, DnssecStatus status = DnssecStatus.Insecure)
        {
            DnsResourceRecord record = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Mx(string owner, string exchange)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.MX, DnsClass.IN, 300, new DnsMXRecordData(10, exchange));
        }

        static DnsResourceRecord Srv(string owner, string target)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.SRV, DnsClass.IN, 300, new DnsSRVRecordData(0, 0, 5060, target));
        }

        static DnsDatagram Response(DnsResourceRecordType type, string qname, DnsResourceRecord answer, params DnsResourceRecord[] additional)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(qname, type, DnsClass.IN)], [answer], additional: additional);
        }

        static async Task<DnsDatagram> QueryCache(DnsCache cache, string qname, DnsResourceRecordType type)
        {
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(qname, type, DnsClass.IN)]);

            return await cache.QueryAsync(request);
        }

        static IEnumerable<string> GlueAddresses(DnsDatagram response)
        {
            return response.Additional.Where(r => r.Type == DnsResourceRecordType.A).Select(r => ((DnsARecordData)r.RDATA).Address.ToString());
        }

        [Fact]
        public async Task MxGlueInsideTheAnswerOwnerZoneIsAttached()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Response(DnsResourceRecordType.MX, "example.com", Mx("example.com", "mail.example.com"), A("mail.example.com", "93.184.216.34")));

            DnsDatagram cached = await QueryCache(cache, "example.com", DnsResourceRecordType.MX);

            Assert.Equal(["93.184.216.34"], GlueAddresses(cached));
        }

        [Fact]
        public async Task MxGlueForAnOutOfZoneExchangeIsNotAttached()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Response(DnsResourceRecordType.MX, "attacker.example", Mx("attacker.example", "mail.victim.example"), A("mail.victim.example", "6.6.6.6")));

            DnsDatagram cached = await QueryCache(cache, "attacker.example", DnsResourceRecordType.MX);

            Assert.Single(cached.Answer);
            Assert.Empty(GlueAddresses(cached));

            // and the poisoned address must not have been stored as the exchange's own A record
            DnsDatagram addressQuery = await QueryCache(cache, "mail.victim.example", DnsResourceRecordType.A);
            if (addressQuery is not null)
                Assert.DoesNotContain("6.6.6.6", addressQuery.Answer.Where(r => r.Type == DnsResourceRecordType.A).Select(r => ((DnsARecordData)r.RDATA).Address.ToString()));
        }

        [Fact]
        public async Task SecureMxGlueIsAttachedEvenWhenOutOfZone()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Response(DnsResourceRecordType.MX, "example.com", Mx("example.com", "mx.other.example"), A("mx.other.example", "203.0.113.7", DnssecStatus.Secure)));

            DnsDatagram cached = await QueryCache(cache, "example.com", DnsResourceRecordType.MX);

            Assert.Equal(["203.0.113.7"], GlueAddresses(cached));
        }

        [Fact]
        public async Task KnownZoneCutDefinesTheBailiwickWhenThereIsOne()
        {
            // a sibling exchange is outside the owner name but inside the zone that served the response
            //records carry cache state, so each cache gets its own copy of the response
            Func<DnsDatagram> response = () => Response(DnsResourceRecordType.MX, "sub.example.com", Mx("sub.example.com", "mail.example.com"), A("mail.example.com", "93.184.216.34"));

            DnsCache withZoneCut = new DnsCache();
            withZoneCut.CacheResponse(response(), false, "example.com");
            Assert.Equal(["93.184.216.34"], GlueAddresses(await QueryCache(withZoneCut, "sub.example.com", DnsResourceRecordType.MX)));

            DnsCache forwarded = new DnsCache();
            forwarded.CacheResponse(response());
            Assert.Empty(GlueAddresses(await QueryCache(forwarded, "sub.example.com", DnsResourceRecordType.MX)));
        }

        [Fact]
        public async Task GlueOutsideTheServingZoneIsRejectedEvenWhenTheZoneCutIsKnown()
        {
            DnsCache cache = new DnsCache();
            cache.CacheResponse(Response(DnsResourceRecordType.MX, "attacker.example", Mx("attacker.example", "mail.victim.example"), A("mail.victim.example", "6.6.6.6")), false, "attacker.example");

            Assert.Empty(GlueAddresses(await QueryCache(cache, "attacker.example", DnsResourceRecordType.MX)));
        }

        [Fact]
        public async Task SrvGlueIsCheckedAgainstTheZoneBehindTheServiceLabels()
        {
            DnsCache inZone = new DnsCache();
            inZone.CacheResponse(Response(DnsResourceRecordType.SRV, "_sip._tcp.example.com", Srv("_sip._tcp.example.com", "sip.example.com"), A("sip.example.com", "93.184.216.34")));
            Assert.Equal(["93.184.216.34"], GlueAddresses(await QueryCache(inZone, "_sip._tcp.example.com", DnsResourceRecordType.SRV)));

            DnsCache outOfZone = new DnsCache();
            outOfZone.CacheResponse(Response(DnsResourceRecordType.SRV, "_sip._tcp.attacker.example", Srv("_sip._tcp.attacker.example", "sip.victim.example"), A("sip.victim.example", "6.6.6.6")));
            Assert.Empty(GlueAddresses(await QueryCache(outOfZone, "_sip._tcp.attacker.example", DnsResourceRecordType.SRV)));
        }

        [Theory]
        [InlineData("mail.example.com", "example.com", null, true)]
        [InlineData("example.com", "example.com", null, true)]
        [InlineData("MAIL.Example.COM", "example.com", null, true)]
        [InlineData("mail.victim.example", "example.com", null, false)]
        [InlineData("badexample.com", "example.com", null, false)]
        [InlineData("mail.example.com", "_sip._tcp.example.com", null, true)]
        [InlineData("mail.victim.example", "_sip._tcp.example.com", null, false)]
        [InlineData("mail.example.com", "sub.example.com", null, false)]
        [InlineData("mail.example.com", "sub.example.com", "example.com", true)]
        [InlineData("mail.victim.example", "example.com", "example.com", false)]
        [InlineData("anything.example", "example.com", "", true)]
        public void InsecureGlueMustBeInsideTheZone(string glueName, string ownerName, string zoneCut, bool expected)
        {
            Assert.Equal(expected, DnsCache.IsGlueInBailiwick(A(glueName, "192.0.2.1"), ownerName, zoneCut));
        }

        [Fact]
        public void SecureGlueIsAlwaysAccepted()
        {
            Assert.True(DnsCache.IsGlueInBailiwick(A("mx.other.example", "192.0.2.1", DnssecStatus.Secure), "example.com", null));
        }

        sealed class FakeDnsClient : IDnsClient
        {
            readonly DnsDatagram _mxResponse;
            readonly Dictionary<string, string> _addresses;

            public readonly List<string> AddressLookups = new List<string>();

            public FakeDnsClient(DnsDatagram mxResponse, Dictionary<string, string> addresses)
            {
                _mxResponse = mxResponse;
                _addresses = addresses;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                if (question.Type == DnsResourceRecordType.MX)
                    return Task.FromResult(_mxResponse);

                lock (AddressLookups)
                    AddressLookups.Add(question.Name);

                DnsResourceRecord answer = A(question.Name, _addresses[question.Name]);

                return Task.FromResult(new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], [answer]));
            }
        }

        [Fact]
        public async Task ResolveMxIgnoresOutOfZoneAdditionalAndResolvesTheExchangeItself()
        {
            DnsDatagram mxResponse = Response(DnsResourceRecordType.MX, "attacker.example", Mx("attacker.example", "mail.victim.example"), A("mail.victim.example", "6.6.6.6"));
            FakeDnsClient client = new FakeDnsClient(mxResponse, new Dictionary<string, string> { { "mail.victim.example", "198.51.100.25" } });

            IReadOnlyList<string> addresses = await DnsClient.ResolveMXAsync(client, "attacker.example", true);

            Assert.Equal(["198.51.100.25"], addresses);
            Assert.Equal(["mail.victim.example"], client.AddressLookups);
        }

        [Fact]
        public async Task ResolveMxStillUsesInZoneAdditional()
        {
            DnsDatagram mxResponse = Response(DnsResourceRecordType.MX, "example.com", Mx("example.com", "mail.example.com"), A("mail.example.com", "93.184.216.34"));
            FakeDnsClient client = new FakeDnsClient(mxResponse, new Dictionary<string, string>());

            IReadOnlyList<string> addresses = await DnsClient.ResolveMXAsync(client, "example.com", true);

            Assert.Equal(["93.184.216.34"], addresses);
            Assert.Empty(client.AddressLookups);
        }

        [Fact]
        public async Task ResolveMxUsesSecureOutOfZoneAdditional()
        {
            DnsDatagram mxResponse = Response(DnsResourceRecordType.MX, "example.com", Mx("example.com", "mx.other.example"), A("mx.other.example", "203.0.113.7", DnssecStatus.Secure));
            FakeDnsClient client = new FakeDnsClient(mxResponse, new Dictionary<string, string>());

            IReadOnlyList<string> addresses = await DnsClient.ResolveMXAsync(client, "example.com", true);

            Assert.Equal(["203.0.113.7"], addresses);
            Assert.Empty(client.AddressLookups);
        }
    }
}
