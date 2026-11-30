using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // A cached DNSKEY set may only be used as a validation anchor when the cache holds it as Secure; Disabled/Unknown (unvalidated) entries must be re-resolved and validated.
    public sealed class DnsClientCachedDnsKeyTrustTests
    {
        // a valid compressed Ed25519 point (the curve base point)
        static readonly byte[] Ed25519BasePoint = Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666");

        static DnsResourceRecord DnsKey(DnssecStatus status)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 300, new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519, new DnssecEddsaPublicKey(Ed25519BasePoint, DnssecAlgorithm.ED25519)));
            record.SetDnssecStatus(status);
            return record;
        }

        [Fact]
        public void EmptyAnswerIsNotSecure()
        {
            Assert.False(DnsClient.AreDnsKeyAnswersSecure(Array.Empty<DnsResourceRecord>()));
        }

        [Fact]
        public void AnswerWithoutDnsKeyIsNotSecure()
        {
            DnsResourceRecord a = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Loopback));
            a.SetDnssecStatus(DnssecStatus.Secure);

            Assert.False(DnsClient.AreDnsKeyAnswersSecure([a]));
        }

        [Theory]
        [InlineData(DnssecStatus.Unknown)]
        [InlineData(DnssecStatus.Disabled)]
        [InlineData(DnssecStatus.Insecure)]
        [InlineData(DnssecStatus.Bogus)]
        [InlineData(DnssecStatus.Indeterminate)]
        public void NonSecureDnsKeyIsNotTrusted(DnssecStatus status)
        {
            Assert.False(DnsClient.AreDnsKeyAnswersSecure([DnsKey(status)]));
        }

        [Fact]
        public void MixedSecureAndDisabledDnsKeysAreNotTrusted()
        {
            Assert.False(DnsClient.AreDnsKeyAnswersSecure([DnsKey(DnssecStatus.Secure), DnsKey(DnssecStatus.Disabled)]));
            Assert.False(DnsClient.AreDnsKeyAnswersSecure([DnsKey(DnssecStatus.Disabled), DnsKey(DnssecStatus.Secure)]));
        }

        [Fact]
        public void AllSecureDnsKeysAreTrusted()
        {
            Assert.True(DnsClient.AreDnsKeyAnswersSecure([DnsKey(DnssecStatus.Secure), DnsKey(DnssecStatus.Secure)]));
        }

        sealed class FixedCache : IDnsCache
        {
            readonly IReadOnlyList<DnsResourceRecord> _answer;

            public FixedCache(IReadOnlyList<DnsResourceRecord> answer)
            {
                _answer = answer;
            }

            public Task<DnsDatagram> QueryAsync(DnsDatagram request, bool serveStale = false, bool findClosestNameServers = false, bool resetExpiry = false)
            {
                return Task.FromResult<DnsDatagram>(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, request.Question, _answer));
            }

            public void CacheResponse(DnsDatagram response, bool isDnssecBadCache = false, string zoneCut = null)
            {
            }
        }

        static Task<IReadOnlyList<DnsResourceRecord>> GetDnsKeyFor(IDnsCache cache)
        {
            DnsResourceRecord ds = new DnsResourceRecord("example.com", DnsResourceRecordType.DS, DnsClass.IN, 300, new DnsARecordData(IPAddress.Loopback));

            MethodInfo method = typeof(DnsClient).GetMethod("GetDnsKeyForAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
            return (Task<IReadOnlyList<DnsResourceRecord>>)method.Invoke(null, [new List<DnsResourceRecord> { ds }, null, cache, (ushort)1232, null, default(System.Threading.CancellationToken)])!;
        }

        [Fact]
        public async Task GetDnsKeyForAsyncReturnsSecureCachedDnsKeys()
        {
            DnsResourceRecord key = DnsKey(DnssecStatus.Secure);

            IReadOnlyList<DnsResourceRecord> result = await GetDnsKeyFor(new FixedCache([key]));

            Assert.Same(key, result[0]);
        }

        [Fact]
        public async Task GetDnsKeyForAsyncDoesNotReturnDisabledCachedDnsKeys()
        {
            DnsResourceRecord forged = DnsKey(DnssecStatus.Disabled);

            // not trusted from cache => falls through to the name server resolution path (no DnsClient supplied here, so it faults instead of returning the forged keys)
            await Assert.ThrowsAsync<NullReferenceException>(async () => await GetDnsKeyFor(new FixedCache([forged])));
        }
    }
}
