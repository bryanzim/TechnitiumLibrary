using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // CVE-2023-50387 / 50868: KeyTrap budgets that actually trip (not only start > 0).
    public sealed class DnssecKeyTrapBudgetTests
    {
        static readonly byte[] Ed25519BasePoint = Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666");

        [Fact]
        public void FourKeyTagDigestCollisionsTripTooManyCryptoValidationsFlag()
        {
            DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 300,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint, 3, DnssecAlgorithm.ED25519, new DnssecEddsaPublicKey(Ed25519BasePoint, DnssecAlgorithm.ED25519)));
            ushort keyTag = ((DnsDNSKEYRecordData)dnsKey.RDATA).ComputedKeyTag;

            List<DnsResourceRecord> badDs = new List<DnsResourceRecord>();
            for (int i = 0; i < 4; i++)
            {
                byte[] digest = new byte[32];
                digest[0] = (byte)(i + 1);
                badDs.Add(new DnsResourceRecord("example.com", DnsResourceRecordType.DS, DnsClass.IN, 300,
                    new DnsDSRecordData(keyTag, DnssecAlgorithm.ED25519, DnssecDigestType.SHA256, digest)));
            }

            List<DnsResourceRecord> match = DnsClient.FindDnsKeysMatchingDS([dnsKey], badDs, "example.com", out bool tooMany);
            Assert.Empty(match);
            Assert.True(tooMany);
        }

        [Fact]
        public void ExhaustedMaxCryptoFailuresReturnsTooManyCryptoValidations()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))];

                uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
                DnsRRSIGRecordData placeholder = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", Array.Empty<byte>());
                Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(placeholder, rrset, out byte[] hash, out _));
                DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(placeholder.TypeCovered, placeholder.Algorithm, placeholder.Labels, placeholder.OriginalTtl, placeholder.SignatureExpiration, placeholder.SignatureInception, placeholder.KeyTag, placeholder.SignersName, rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                DnsClient.ResolverContext context = new DnsClient.ResolverContext();
                while (context.MaxCryptoFailures > 0)
                    context.DecrementMaxCryptoFailures();

                Assert.False(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode error, context));
                Assert.Equal(EDnsExtendedDnsErrorCode.TooManyCryptoValidations, error);
            }
        }

        [Fact]
        public async Task ExhaustedNsec3HashBudgetReturnsTooManyNsec3HashOperations()
        {
            DnsNSEC3RecordData nsec3 = new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, Array.Empty<byte>(), new byte[20], [DnsResourceRecordType.SOA, DnsResourceRecordType.NS]);
            DnsResourceRecord record = new DnsResourceRecord(nsec3.ComputeHashedOwnerName("example.com") + ".example.com", DnsResourceRecordType.NSEC3, DnsClass.IN, 60, nsec3);
            record.SetDnssecStatus(DnssecStatus.Secure);

            DnsClient.ResolverContext context = new DnsClient.ResolverContext();
            while (context.MaxNsec3Hashes > 0)
                context.DecrementMaxNsec3Hashes();
            while (context.MaxNsec3Suspensions > 1)
                context.DecrementMaxNsec3Suspensions();

            DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync([record], "www.example.com", DnsResourceRecordType.A, false, null, null, context);
            Assert.Equal(DnssecProofOfNonExistence.TooManyNsec3HashOperations, proof);
        }

        [Fact]
        public async Task ExhaustedMaxCryptoValidationsAndSuspensionsRejectsFurtherRrsetValidation()
        {
            DnsClient.ResolverContext context = new DnsClient.ResolverContext();
            while (context.MaxCryptoValidations > 0)
                context.DecrementMaxCryptoValidations();
            while (context.MaxCryptoSuspensions > 1)
                context.DecrementMaxCryptoSuspensions();

            Assert.False(await DnsClient.TryConsumeRrsetCryptoValidationBudgetAsync(context));
            Assert.Equal(0, context.MaxCryptoValidations);
            Assert.Equal(1, context.MaxCryptoSuspensions);
        }

        [Fact]
        public async Task ExhaustedMaxCryptoValidationsSuspendsAndResetsThePerRrsetBudget()
        {
            DnsClient.ResolverContext context = new DnsClient.ResolverContext();
            int startingValidations = context.MaxCryptoValidations;
            int startingSuspensions = context.MaxCryptoSuspensions;

            while (context.MaxCryptoValidations > 0)
                context.DecrementMaxCryptoValidations();

            Assert.True(await DnsClient.TryConsumeRrsetCryptoValidationBudgetAsync(context));
            Assert.Equal(startingValidations - 1, context.MaxCryptoValidations);
            Assert.Equal(startingSuspensions - 1, context.MaxCryptoSuspensions);
        }
    }
}
