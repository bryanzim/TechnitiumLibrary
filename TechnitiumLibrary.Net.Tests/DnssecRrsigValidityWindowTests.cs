using System;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RRSIG inception/expiration window accepts current time and rejects expired / not-yet-valid / expired-before-valid.
    public sealed class DnssecRrsigValidityWindowTests
    {
        static readonly byte[] Ed25519BasePoint = Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666");

        [Fact]
        public void CurrentWindowIsAcceptedPastCrypto()
        {
            DnsResourceRecord dnsKey = DnsKey();
            ushort keyTag = ((DnsDNSKEYRecordData)dnsKey.RDATA).ComputedKeyTag;
            uint now = Now();
            DnsRRSIGRecordData rrsig = Rrsig(expiration: now + 3600, inception: now - 60, keyTag);

            // Signature bytes are garbage; window checks run first then crypto fails as Bogus.
            Assert.False(rrsig.IsSignatureValid([A()], [dnsKey], out EDnsExtendedDnsErrorCode code));
            Assert.Equal(EDnsExtendedDnsErrorCode.DnssecBogus, code);
        }

        [Fact]
        public void SignatureExpiredIsRejected()
        {
            uint now = Now();
            DnsRRSIGRecordData rrsig = Rrsig(expiration: now - 10, inception: now - 3600, keyTag: 1);

            Assert.False(rrsig.IsSignatureValid([A()], [DnsKey()], out EDnsExtendedDnsErrorCode code));
            Assert.Equal(EDnsExtendedDnsErrorCode.SignatureExpired, code);
        }

        [Fact]
        public void SignatureNotYetValidIsRejected()
        {
            uint now = Now();
            DnsRRSIGRecordData rrsig = Rrsig(expiration: now + 7200, inception: now + 60, keyTag: 1);

            Assert.False(rrsig.IsSignatureValid([A()], [DnsKey()], out EDnsExtendedDnsErrorCode code));
            Assert.Equal(EDnsExtendedDnsErrorCode.SignatureNotYetValid, code);
        }

        [Fact]
        public void SignatureExpiredBeforeValidIsRejected()
        {
            uint now = Now();
            // Inception after expiration (serial arithmetic): expired-before-valid.
            DnsRRSIGRecordData rrsig = Rrsig(expiration: now - 100, inception: now + 100, keyTag: 1);

            Assert.False(rrsig.IsSignatureValid([A()], [DnsKey()], out EDnsExtendedDnsErrorCode code));
            Assert.Equal(EDnsExtendedDnsErrorCode.SignatureExpiredBeforeValid, code);
        }

        static DnsRRSIGRecordData Rrsig(uint expiration, uint inception, ushort keyTag)
        {
            return new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ED25519, 2, 300, expiration, inception, keyTag, "example.com", new byte[64]);
        }

        static DnsResourceRecord A()
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
        }

        static DnsResourceRecord DnsKey()
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519, new DnssecEddsaPublicKey(Ed25519BasePoint, DnssecAlgorithm.ED25519)));
        }

        static uint Now()
        {
            return unchecked((uint)(long)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds);
        }
    }
}
