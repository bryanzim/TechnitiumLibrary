using System;
using System.Net;
using System.Security.Cryptography;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnssecSignatureLengthTests
    {
        [Fact]
        public void ShortEcdsaSignatureIsInvalid()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters parameters = ecdsa.ExportParameters(false);
                parameters.Q.X = FixedLength(parameters.Q.X, 32);
                parameters.Q.Y = FixedLength(parameters.Q.Y, 32);

                DnssecEcdsaPublicKey key = new DnssecEcdsaPublicKey(parameters);
                byte[] hash = SHA256.HashData(new byte[] { 1, 2, 3 });

                Assert.False(key.IsSignatureValid(hash, new byte[] { 1, 2, 3, 4 }, HashAlgorithmName.SHA256));
                Assert.False(key.IsSignatureValid(hash, new byte[64], HashAlgorithmName.SHA256));
            }
        }

        [Fact]
        public void ShortRsaSignatureIsInvalid()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey key = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                byte[] hash = SHA256.HashData(new byte[] { 1, 2, 3 });

                Assert.False(key.IsSignatureValid(hash, new byte[] { 1, 2, 3, 4 }, HashAlgorithmName.SHA256));
            }
        }

        [Fact]
        public void ShortRsaRrsigIsBogusInsteadOfThrowing()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord address = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));

                uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
                DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", new byte[] { 1, 2, 3, 4 });

                bool valid = rrsig.IsSignatureValid(new DnsResourceRecord[] { address }, new DnsResourceRecord[] { dnsKey }, out EDnsExtendedDnsErrorCode errorCode);

                Assert.False(valid);
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, errorCode);
            }
        }

        [Fact]
        public void ShortEcdsaRrsigIsBogusInsteadOfThrowing()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters parameters = ecdsa.ExportParameters(false);
                parameters.Q.X = FixedLength(parameters.Q.X, 32);
                parameters.Q.Y = FixedLength(parameters.Q.Y, 32);

                DnssecEcdsaPublicKey publicKey = new DnssecEcdsaPublicKey(parameters);
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ECDSAP256SHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord address = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));

                uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
                DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", new byte[] { 1, 2, 3, 4 });

                bool valid = rrsig.IsSignatureValid(new DnsResourceRecord[] { address }, new DnsResourceRecord[] { dnsKey }, out EDnsExtendedDnsErrorCode errorCode);

                Assert.False(valid);
                Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, errorCode);
            }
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
