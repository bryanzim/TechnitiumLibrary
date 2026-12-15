using System;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc8624AlgorithmTests
    {
        [Fact]
        public void Rsamd5PublicKeyIsNotAlgorithmSupported()
        {
            DnssecPublicKey key = DnssecPublicKey.Parse(DnssecAlgorithm.RSAMD5, new byte[] { 0x01, 0x02, 0x03, 0x04 });

            Assert.False(key.IsAlgorithmSupported);
        }

        [Fact]
        public void Rsamd5KeyTagUsesTheModulusTailFormula()
        {
            // RFC 4034 Appendix B: for algorithm 1, key tag is the 3rd-to-last and 2nd-to-last octets of the RDATA public key.
            byte[] rawPublicKey = new byte[10];
            rawPublicKey[7] = 0x12; // length - 3
            rawPublicKey[8] = 0x34; // length - 2
            rawPublicKey[9] = 0xFF; // ignored by the RSAMD5 key-tag formula

            DnsDNSKEYRecordData dnsKey = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSAMD5, DnssecPublicKey.Parse(DnssecAlgorithm.RSAMD5, rawPublicKey));

            Assert.False(dnsKey.PublicKey.IsAlgorithmSupported);
            Assert.Equal((ushort)0x1234, dnsKey.ComputedKeyTag);
        }

        [Theory]
        [InlineData(DnssecAlgorithm.RSASHA1)]
        [InlineData(DnssecAlgorithm.RSASHA1_NSEC3_SHA1)]
        public void ObsoleteRsaSha1AlgorithmsAreUnsupportedForRrsetHash(DnssecAlgorithm algorithm)
        {
            DnsResourceRecord address = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));
            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(DnsResourceRecordType.A, algorithm, 2, 300, 2000000000u, 1700000000u, 12345, "example.com", new byte[] { 0x01 });

            Assert.False(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, [address], out byte[] hash, out EDnsExtendedDnsErrorCode error));
            Assert.Null(hash);
            Assert.Equal(EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm, error);
        }
    }
}
