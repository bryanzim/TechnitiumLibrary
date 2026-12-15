using System;
using System.Net;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Positive RRSIG crypto verify for RSA / ECDSA P-256 / Ed25519 via DnsRRSIGRecordData.IsSignatureValid.
    public sealed class DnssecRrsigCryptoVerifyTests
    {
        [Fact]
        public void RsaSha256ValidSignatureVerifiesAndTamperedFails()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [A("example.com", "192.0.2.1")];

                DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.RSASHA256, hash => rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
                Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

                DnsRRSIGRecordData bad = Tamper(rrsig);
                Assert.False(bad.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
            }
        }

        [Fact]
        public void EcdsaP256ValidSignatureVerifiesAndTamperedFails()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters parameters = ecdsa.ExportParameters(false);
                parameters.Q.X = FixedLength(parameters.Q.X, 32);
                parameters.Q.Y = FixedLength(parameters.Q.Y, 32);

                DnssecEcdsaPublicKey publicKey = new DnssecEcdsaPublicKey(parameters);
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ECDSAP256SHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [A("example.com", "192.0.2.10")];

                DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.ECDSAP256SHA256, hash => ecdsa.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

                Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
                Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

                Assert.False(Tamper(rrsig).IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
            }
        }

        [Fact]
        public void EcdsaP384ValidSignatureVerifiesAndTamperedFails()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384))
            {
                ECParameters parameters = ecdsa.ExportParameters(false);
                parameters.Q.X = FixedLength(parameters.Q.X, 48);
                parameters.Q.Y = FixedLength(parameters.Q.Y, 48);

                DnssecEcdsaPublicKey publicKey = new DnssecEcdsaPublicKey(parameters);
                Assert.Equal(96, publicKey.RawPublicKey.Length);

                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ECDSAP384SHA384, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [A("example.com", "192.0.2.15")];

                DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.ECDSAP384SHA384, hash => ecdsa.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

                Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
                Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

                Assert.False(Tamper(rrsig).IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
            }
        }

        [Fact]
        public void Ed25519ValidSignatureVerifiesAndTamperedFails()
        {
            Ed25519KeyPairGenerator generator = new Ed25519KeyPairGenerator();
            generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
            var keyPair = generator.GenerateKeyPair();
            Ed25519PrivateKeyParameters privateKey = (Ed25519PrivateKeyParameters)keyPair.Private;
            Ed25519PublicKeyParameters publicKeyParams = (Ed25519PublicKeyParameters)keyPair.Public;

            DnssecEddsaPublicKey publicKey = new DnssecEddsaPublicKey(publicKeyParams);
            DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519, publicKey);
            DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
            DnsResourceRecord[] rrset = [A("example.com", "192.0.2.20")];

            DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.ED25519, data =>
            {
                Ed25519Signer signer = new Ed25519Signer();
                signer.Init(true, privateKey);
                signer.BlockUpdate(data);
                return signer.GenerateSignature();
            });

            Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
            Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

            Assert.False(Tamper(rrsig).IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
            Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
        }

        [Fact]
        public void Ed448ValidSignatureVerifiesAndTamperedFails()
        {
            Ed448KeyPairGenerator generator = new Ed448KeyPairGenerator();
            generator.Init(new Ed448KeyGenerationParameters(new SecureRandom()));
            var keyPair = generator.GenerateKeyPair();
            Ed448PrivateKeyParameters privateKey = (Ed448PrivateKeyParameters)keyPair.Private;
            Ed448PublicKeyParameters publicKeyParams = (Ed448PublicKeyParameters)keyPair.Public;

            DnssecEddsaPublicKey publicKey = new DnssecEddsaPublicKey(publicKeyParams);
            Assert.Equal(57, publicKey.RawPublicKey.Length);

            DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED448, publicKey);
            DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
            DnsResourceRecord[] rrset = [A("example.com", "192.0.2.25")];

            DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.ED448, data =>
            {
                Ed448Signer signer = new Ed448Signer([]);
                signer.Init(true, privateKey);
                signer.BlockUpdate(data);
                return signer.GenerateSignature();
            });

            Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
            Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

            Assert.False(Tamper(rrsig).IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
            Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
        }

        [Fact]
        public void RsaSha512ValidSignatureVerifiesAndTamperedFails()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA512, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [A("example.com", "192.0.2.30")];

                DnsRRSIGRecordData rrsig = Sign(rrset, dnsKeyData, DnssecAlgorithm.RSASHA512, hash => rsa.SignHash(hash, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));

                Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
                Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);

                Assert.False(Tamper(rrsig).IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode bogus));
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, bogus);
            }
        }

        static DnsRRSIGRecordData Sign(DnsResourceRecord[] rrset, DnsDNSKEYRecordData dnsKeyData, DnssecAlgorithm algorithm, Func<byte[], byte[]> sign)
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData placeholder = new DnsRRSIGRecordData(DnsResourceRecordType.A, algorithm, DnsRRSIGRecordData.GetLabelCount(rrset[0].Name), 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", Array.Empty<byte>());

            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(placeholder, rrset, out byte[] hash, out _));
            return new DnsRRSIGRecordData(placeholder.TypeCovered, placeholder.Algorithm, placeholder.Labels, placeholder.OriginalTtl, placeholder.SignatureExpiration, placeholder.SignatureInception, placeholder.KeyTag, placeholder.SignersName, sign(hash));
        }

        static DnsRRSIGRecordData Tamper(DnsRRSIGRecordData rrsig)
        {
            byte[] bad = (byte[])rrsig.Signature.Clone();
            bad[0] ^= 0xFF;
            return new DnsRRSIGRecordData(rrsig.TypeCovered, rrsig.Algorithm, rrsig.Labels, rrsig.OriginalTtl, rrsig.SignatureExpiration, rrsig.SignatureInception, rrsig.KeyTag, rrsig.SignersName, bad);
        }

        static DnsResourceRecord A(string name, string address)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
        }

        static byte[] FixedLength(byte[] value, int length)
        {
            if (value.Length == length)
                return value;

            byte[] padded = new byte[length];
            Buffer.BlockCopy(value, 0, padded, length - value.Length, value.Length);
            return padded;
        }
    }
}
