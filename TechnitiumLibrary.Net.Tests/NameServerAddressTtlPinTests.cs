using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NameServerAddressTtlPinTests
    {
        private static DnsResourceRecord A(uint ttl, string ip = "192.0.2.1")
        {
            return new DnsResourceRecord("ns.example", DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse(ip)));
        }

        private static DnsResourceRecord Aaaa(uint ttl)
        {
            return new DnsResourceRecord("ns.example", DnsResourceRecordType.AAAA, DnsClass.IN, ttl, new DnsAAAARecordData(IPAddress.Parse("2001:db8::1")));
        }

        private static DnsResourceRecord Cname(uint ttl)
        {
            return new DnsResourceRecord("alias.example", DnsResourceRecordType.CNAME, DnsClass.IN, ttl, new DnsCNAMERecordData("ns.example"));
        }

        [Fact]
        public void TheShortestAddressRecordTtlWins()
        {
            Assert.Equal(60u, NameServerAddress.GetIPEndPointTtl(new[] { A(3000), A(60, "192.0.2.2"), A(900, "192.0.2.3") }));
            Assert.Equal(120u, NameServerAddress.GetIPEndPointTtl(new[] { Aaaa(120), Aaaa(500) }));
        }

        [Fact]
        public void NonAddressRecordsDoNotAffectTheTtl()
        {
            Assert.Equal(600u, NameServerAddress.GetIPEndPointTtl(new[] { Cname(5), A(600) }));
        }

        [Fact]
        public void TheTtlIsClampedBetweenThirtySecondsAndOneHour()
        {
            Assert.Equal(NameServerAddress.IP_ENDPOINT_MIN_TTL, NameServerAddress.GetIPEndPointTtl(new[] { A(0) }));
            Assert.Equal(30u, NameServerAddress.GetIPEndPointTtl(new[] { A(1) }));
            Assert.Equal(NameServerAddress.IP_ENDPOINT_MAX_TTL, NameServerAddress.GetIPEndPointTtl(new[] { A(86400) }));
            Assert.Equal(3600u, NameServerAddress.GetIPEndPointTtl(new[] { A(3600) }));
        }

        [Fact]
        public void WithoutAddressRecordsTheDefaultApplies()
        {
            Assert.Equal(300u, NameServerAddress.GetIPEndPointTtl(null));
            Assert.Equal(300u, NameServerAddress.GetIPEndPointTtl(new List<DnsResourceRecord>()));
            Assert.Equal(300u, NameServerAddress.GetIPEndPointTtl(new[] { Cname(10) }));
        }

        [Fact]
        public async Task ResolveIPAddressPinsForTheClampedMinimumTtl()
        {
            NameServerAddress server = new NameServerAddress(new DomainEndPoint("ns.example", 53));

            await server.ResolveIPAddressAsync(new FakeClient(A(10), A(100000, "192.0.2.9")), allowPrivateNameServers: true);

            Assert.False(server.IsIPEndPointStale);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), server.IPEndPoint.Address);

            await Task.Delay(50);
            Assert.False(server.IsIPEndPointStale); //clamped up from 10s to 30s
        }

        private sealed class FakeClient : IDnsClient
        {
            private readonly DnsResourceRecord[] _answers;

            public FakeClient(params DnsResourceRecord[] answers)
            {
                _answers = answers;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new[] { question }, _answers));
            }
        }
    }
}
