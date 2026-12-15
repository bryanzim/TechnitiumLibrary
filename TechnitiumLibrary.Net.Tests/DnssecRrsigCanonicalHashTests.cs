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
    // RFC 4034 §6.2–6.3: RRSIG canonical hash uses Original TTL, RR ordering, and Labels wildcard rewrite.
    public sealed class DnssecRrsigCanonicalHashTests
    {
        [Fact]
        public void OriginalTtlIsUsedInTheRrsetHash()
        {
            DnsResourceRecord[] rrset =
            [
                new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 9999, new DnsARecordData(IPAddress.Parse("192.0.2.2")))
            ];

            DnsRRSIGRecordData ttl300 = Placeholder(rrset[0].Name, 300, labels: 2);
            DnsRRSIGRecordData ttl600 = Placeholder(rrset[0].Name, 600, labels: 2);

            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(ttl300, rrset, out byte[] hash300, out _));
            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(ttl600, rrset, out byte[] hash600, out _));
            Assert.NotEqual(hash300, hash600);
        }

        [Fact]
        public void MultiRrCanonicalOrderIsIndependentOfInputOrder()
        {
            DnsResourceRecord first = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsResourceRecord second = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.2")));
            DnsRRSIGRecordData rrsig = Placeholder("example.com", 300, labels: 2);

            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, [first, second], out byte[] forward, out _));
            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, [second, first], out byte[] reverse, out _));
            Assert.Equal(forward, reverse);
        }

        [Fact]
        public void LabelsGreaterThanOwnerNameYieldsRrsigsMissing()
        {
            DnsResourceRecord[] rrset = [new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))];
            DnsRRSIGRecordData rrsig = Placeholder("example.com", 300, labels: 3); // owner has 2 labels

            Assert.False(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, rrset, out byte[] hash, out EDnsExtendedDnsErrorCode error));
            Assert.Null(hash);
            Assert.Equal(EDnsExtendedDnsErrorCode.RRSIGsMissing, error);
        }

        [Fact]
        public void LabelsLessThanOwnerRewritesNsecOwnerToWildcardForm()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                DnssecRsaPublicKey publicKey = new DnssecRsaPublicKey(rsa.ExportParameters(false));
                DnsDNSKEYRecordData dnsKeyData = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA256, publicKey);
                DnsResourceRecord dnsKey = new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, dnsKeyData);

                DnsResourceRecord nsec = new DnsResourceRecord("a.b.example.com", DnsResourceRecordType.NSEC, DnsClass.IN, 300, new DnsNSECRecordData("z.example.com", [DnsResourceRecordType.A]));
                DnsResourceRecord[] rrset = [nsec];

                uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
                DnsRRSIGRecordData placeholder = new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.RSASHA256, 2, 300, now + 3600, now - 60, dnsKeyData.ComputedKeyTag, "example.com", Array.Empty<byte>());
                Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(placeholder, rrset, out byte[] hash, out _));
                DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(placeholder.TypeCovered, placeholder.Algorithm, placeholder.Labels, placeholder.OriginalTtl, placeholder.SignatureExpiration, placeholder.SignatureInception, placeholder.KeyTag, placeholder.SignersName, rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                Assert.Equal("a.b.example.com", nsec.Name);
                Assert.True(rrsig.IsSignatureValid(rrset, [dnsKey], out EDnsExtendedDnsErrorCode ok));
                Assert.Equal(EDnsExtendedDnsErrorCode.Other, ok);
                Assert.Equal("*.example.com", nsec.Name);
            }
        }

        static DnsRRSIGRecordData Placeholder(string signer, uint originalTtl, byte labels)
        {
            uint now = unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
            return new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.RSASHA256, labels, originalTtl, now + 3600, now - 60, 1, signer, Array.Empty<byte>());
        }
    }
}
