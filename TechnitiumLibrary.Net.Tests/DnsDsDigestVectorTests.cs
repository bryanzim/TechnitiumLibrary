using System;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // DS CreateDS known digests: RFC 4509 SHA-256 (same key as RFC 4034) and SHA-384 of that key.
    public sealed class DnsDsDigestVectorTests
    {
        // RFC 4034 Appendix A / RFC 4509 §2.3 example DNSKEY.
        const string Rfc4034PublicKey = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==";

        [Fact]
        public void CreateDsSha256MatchesRfc4509Vector()
        {
            DnsDNSKEYRecordData dnsKey = Rfc4034DnsKey();
            DnsDSRecordData ds = dnsKey.CreateDS("dskey.example.com", DnssecDigestType.SHA256);

            Assert.Equal((ushort)60485, ds.KeyTag);
            Assert.Equal(DnssecAlgorithm.RSASHA1, ds.Algorithm);
            Assert.Equal(DnssecDigestType.SHA256, ds.DigestType);
            Assert.Equal("D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A", Convert.ToHexString(ds.Digest));
            Assert.True(dnsKey.IsDnsKeyValid("dskey.example.com", ds));
        }

        [Fact]
        public void CreateDsSha384MatchesKnownDigestOfRfc4034Key()
        {
            // Same owner+DNSKEY input as RFC 4509; SHA-384 digest of that canonical form.
            DnsDNSKEYRecordData dnsKey = Rfc4034DnsKey();
            DnsDSRecordData ds = dnsKey.CreateDS("dskey.example.com", DnssecDigestType.SHA384);

            Assert.Equal((ushort)60485, ds.KeyTag);
            Assert.Equal(DnssecDigestType.SHA384, ds.DigestType);
            Assert.Equal("AB64DBEBE13C0B6BAE558B78CCAB93B836F8ADA4CBED2D4484A8715A819DE7B9E846315E70EA5D884B377394BDAF16A3", Convert.ToHexString(ds.Digest));
            Assert.True(dnsKey.IsDnsKeyValid("dskey.example.com", ds));
        }

        static DnsDNSKEYRecordData Rfc4034DnsKey()
        {
            return new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.RSASHA1, DnssecPublicKey.Parse(DnssecAlgorithm.RSASHA1, Convert.FromBase64String(Rfc4034PublicKey)));
        }
    }
}
