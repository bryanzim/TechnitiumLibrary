using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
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

        static DnsResourceRecord DnsKey(DnssecStatus status, DnsDnsKeyFlag flags = DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 300, new DnsDNSKEYRecordData(flags, 3, DnssecAlgorithm.ED25519, new DnssecEddsaPublicKey(Ed25519BasePoint, DnssecAlgorithm.ED25519)));
            record.SetDnssecStatus(status);
            return record;
        }

        static DnsResourceRecord Zsk(DnssecStatus status)
        {
            return DnsKey(status, DnsDnsKeyFlag.ZoneKey);
        }

        static DnsResourceRecord DsFor(DnsResourceRecord dnsKey)
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.DS, DnsClass.IN, 300, (dnsKey.RDATA as DnsDNSKEYRecordData)!.CreateDS(dnsKey.Name, DnssecDigestType.SHA256));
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

        static Task<IReadOnlyList<DnsResourceRecord>> GetDnsKeyFor(IDnsCache cache, DnsResourceRecord ds)
        {
            MethodInfo method = typeof(DnsClient).GetMethod("GetDnsKeyForAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
            return (Task<IReadOnlyList<DnsResourceRecord>>)method.Invoke(null, [new List<DnsResourceRecord> { ds }, null, cache, (ushort)1232, null, default(System.Threading.CancellationToken)])!;
        }

        [Fact]
        public async Task GetDnsKeyForAsyncReturnsSecureCachedDnsKeysBoundToDs()
        {
            DnsResourceRecord ksk = DnsKey(DnssecStatus.Secure);
            DnsResourceRecord zsk = Zsk(DnssecStatus.Secure);

            IReadOnlyList<DnsResourceRecord> result = await GetDnsKeyFor(new FixedCache([zsk, ksk]), DsFor(ksk));

            Assert.Same(zsk, result[0]);
            Assert.Same(ksk, result[1]);
        }

        [Fact]
        public async Task GetDnsKeyForAsyncDoesNotReturnSecureCachedDnsKeysThatDoNotMatchDs()
        {
            // Secure-looking set whose only key is a ZSK (as when a ZSK signed the DNSKEY RRset); the DS names a different (SEP) key
            DnsResourceRecord zsk = Zsk(DnssecStatus.Secure);
            DnsResourceRecord ksk = DnsKey(DnssecStatus.Secure);

            await Assert.ThrowsAsync<NullReferenceException>(async () => await GetDnsKeyFor(new FixedCache([zsk]), DsFor(ksk)));
        }

        [Fact]
        public async Task GetDnsKeyForAsyncDoesNotReturnSecureCachedDnsKeysMatchingDsOnlyViaRevokedKey()
        {
            DnsResourceRecord revoked = DnsKey(DnssecStatus.Secure, DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint | DnsDnsKeyFlag.Revoke);

            await Assert.ThrowsAsync<NullReferenceException>(async () => await GetDnsKeyFor(new FixedCache([revoked]), DsFor(revoked)));
        }

        [Fact]
        public void FindDnsKeysMatchingDsReturnsOnlyDsMatchingNonRevokedKeys()
        {
            DnsResourceRecord ksk = DnsKey(DnssecStatus.Secure);
            DnsResourceRecord zsk = Zsk(DnssecStatus.Secure);
            DnsResourceRecord revoked = DnsKey(DnssecStatus.Secure, DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint | DnsDnsKeyFlag.Revoke);

            List<DnsResourceRecord> match = DnsClient.FindDnsKeysMatchingDS([zsk, revoked, ksk], [DsFor(ksk)], "example.com", out bool tooMany);
            Assert.False(tooMany);
            Assert.Single(match);
            Assert.Same(ksk, match[0]);

            Assert.Empty(DnsClient.FindDnsKeysMatchingDS([zsk, ksk], [DsFor(revoked)], "example.com", out _));
            Assert.Empty(DnsClient.FindDnsKeysMatchingDS([ksk], [DsFor(ksk)], "other.example", out _));
        }

        [Fact]
        public void RevokedDnsKeyIsNotUsedToVerifyDnsKeyRrset()
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsResourceRecord revoked = DnsKey(DnssecStatus.Secure, DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint | DnsDnsKeyFlag.Revoke);
            DnsResourceRecord ksk = DnsKey(DnssecStatus.Secure);

            DnsRRSIGRecordData Rrsig(DnsResourceRecord signer) => new DnsRRSIGRecordData(DnsResourceRecordType.DNSKEY, DnssecAlgorithm.ED25519, 2, 300, now + 3600, now - 60, (signer.RDATA as DnsDNSKEYRecordData)!.ComputedKeyTag, "example.com", new byte[64]);

            // control: an unrevoked key is actually tried for the signature (bad signature => Bogus)
            Assert.False(Rrsig(ksk).IsSignatureValid([ksk], [ksk], out EDnsExtendedDnsErrorCode control));
            Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, control);

            // a revoked key is never tried, even for the DNSKEY RRset
            Assert.False(Rrsig(revoked).IsSignatureValid([revoked], [revoked], out EDnsExtendedDnsErrorCode code));
            Assert.NotEqual(EDnsExtendedDnsErrorCode.DnssecBogus, code);
        }

        [Fact]
        public async Task GetDnsKeyForAsyncDoesNotReturnDisabledCachedDnsKeys()
        {
            DnsResourceRecord forged = DnsKey(DnssecStatus.Disabled);

            // not trusted from cache => falls through to the name server resolution path (no DnsClient supplied here, so it faults instead of returning the forged keys)
            await Assert.ThrowsAsync<NullReferenceException>(async () => await GetDnsKeyFor(new FixedCache([forged]), DsFor(forged)));
        }
    }
}
