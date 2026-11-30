using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsFamilyIndependenceTests
    {
        [Fact]
        public async Task AnIpv4FailureStillReturnsIpv6Addresses()
        {
            IPAddress ipv6 = IPAddress.Parse("2001:db8::5");

            using (HttpClientNetworkHandler handler = new HttpClientNetworkHandler())
            {
                handler.NetworkType = HttpClientNetworkType.PreferIPv6;
                handler.DnsClient = new FamilyDnsClient(failA: true, failAaaa: false, ipv6);

                HttpClientNetworkHandler.DnsResolutionResult result = await handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None);

                Assert.Equal(ipv6, Assert.Single(result.Addresses));
            }
        }

        [Fact]
        public async Task AnIpv6FailureStillReturnsIpv4Addresses()
        {
            IPAddress ipv4 = IPAddress.Parse("203.0.113.5");

            using (HttpClientNetworkHandler handler = new HttpClientNetworkHandler())
            {
                handler.NetworkType = HttpClientNetworkType.PreferIPv6;
                handler.DnsClient = new FamilyDnsClient(failA: false, failAaaa: true, ipv4);

                HttpClientNetworkHandler.DnsResolutionResult result = await handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None);

                Assert.Equal(ipv4, Assert.Single(result.Addresses));
            }
        }

        [Fact]
        public async Task BothAddressFamiliesFailingStillFailsTheLookup()
        {
            using (HttpClientNetworkHandler handler = new HttpClientNetworkHandler())
            {
                handler.NetworkType = HttpClientNetworkType.PreferIPv6;
                handler.DnsClient = new FamilyDnsClient(failA: true, failAaaa: true, null);

                await Assert.ThrowsAnyAsync<HttpRequestException>(() => handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None).AsTask());
            }
        }

        sealed class FamilyDnsClient : IDnsClient
        {
            readonly bool _failA;
            readonly bool _failAaaa;
            readonly IPAddress _address;

            public FamilyDnsClient(bool failA, bool failAaaa, IPAddress address)
            {
                _failA = failA;
                _failAaaa = failAaaa;
                _address = address;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                if ((question.Type == DnsResourceRecordType.A) && _failA)
                    return Task.FromResult(Failure(question));

                if ((question.Type == DnsResourceRecordType.AAAA) && _failAaaa)
                    throw new DnsClientException("AAAA lookup failed.");

                DnsResourceRecord answer = question.Type == DnsResourceRecordType.AAAA
                    ? new DnsResourceRecord(question.Name, DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(_address))
                    : new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(_address));

                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, new DnsResourceRecord[] { answer }));
            }

            static DnsDatagram Failure(DnsQuestionRecord question)
            {
                return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { question });
            }
        }
    }
}
