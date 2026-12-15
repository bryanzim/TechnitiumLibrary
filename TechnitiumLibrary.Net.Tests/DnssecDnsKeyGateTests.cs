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
    // DNSKEY acceptance gates: protocol must be 3 and Zone Key bit must be set.
    public sealed class DnssecDnsKeyGateTests
    {
        [Fact]
        public void ProtocolOtherThanThreeIsIgnoredAsDnskeyMissing()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                (DnsResourceRecord[] rrset, DnsRRSIGRecordData rrsig, DnsResourceRecord badKey) = SignWithProtocol(rsa, protocol: 2);

                Assert.False(rrsig.IsSignatureValid(rrset, [badKey], out EDnsExtendedDnsErrorCode error));
                Assert.Equal(EDnsExtendedDnsErrorCode.DNSKEYMissing, error);
            }
        }

        [Fact]
        public void MissingZoneKeyBitYieldsNoZoneKeyBitSet()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(0, 3, DnssecAlgorithm.RSASHA256, publicKey); // no ZoneKey
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
                DnsResourceRecord[] rrset = [A("example.com", "192.0.2.1")];

                uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
                DnsRRSIGRecordData placeholder = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", Array.Empty<byte>());
                Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(placeholder, rrset, out byte[] hash, out _));
                DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(placeholder.TypeCovered, placeholder.Algorithm, placeholder.Labels, placeholder.OriginalTtl, placeholder.SignatureExpiration, placeholder.SignatureInception, placeholder.KeyTag, placeholder.SignersName, rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                Assert.False(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode error));
                Assert.Equal(EDnsExtendedDnsErrorCode.NoZoneKeyBitSet, error);
            }
        }

        static (DnsResourceRecord[] rrset, DnsRRSIGRecordData rrsig, DnsResourceRecord dnsKey) SignWithProtocol(RSA rsa, byte protocol)
        {
            DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
            DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, protocol, DnssecAlgorithm.RSASHA256, publicKey);
            DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);
            DnsResourceRecord[] rrset = [A("example.com", "192.0.2.1")];

            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            DnsRRSIGRecordData placeholder = new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", Array.Empty<byte>());
            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(placeholder, rrset, out byte[] hash, out _));
            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(placeholder.TypeCovered, placeholder.Algorithm, placeholder.Labels, placeholder.OriginalTtl, placeholder.SignatureExpiration, placeholder.SignatureInception, placeholder.KeyTag, placeholder.SignersName, rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

            return (rrset, rrsig, dnsKey);
        }

        static DnsResourceRecord A(string name, string address)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
        }
    }
}
