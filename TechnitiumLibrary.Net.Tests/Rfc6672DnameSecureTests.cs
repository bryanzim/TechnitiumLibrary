using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc6672DnameSecureTests
    {
        [Fact]
        public void SecureDnameMakesAMatchingSynthesizedCnameSecure()
        {
            DnsResourceRecord dname = new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));
            dname.SetDnssecStatus(DnssecStatus.Secure);

            DnsResourceRecord cname = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("www.example.net"));

            Assert.True(DnsClient.TryInheritSecureStatusFromSynthesizedDname(cname, [dname, cname]));
            Assert.Equal(DnssecStatus.Secure, cname.DnssecStatus);
        }

        [Theory]
        [InlineData(DnssecStatus.Bogus)]
        [InlineData(DnssecStatus.Insecure)]
        [InlineData(DnssecStatus.Indeterminate)]
        public void NonSecureDnameDoesNotUpgradeASynthesizedCname(DnssecStatus status)
        {
            DnsResourceRecord dname = new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));
            dname.SetDnssecStatus(status);

            DnsResourceRecord cname = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("www.example.net"));

            Assert.False(DnsClient.TryInheritSecureStatusFromSynthesizedDname(cname, [dname, cname]));
            Assert.NotEqual(DnssecStatus.Secure, cname.DnssecStatus);
        }

        [Fact]
        public void ANonMatchingCnameTargetIsNotInherited()
        {
            DnsResourceRecord dname = new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));
            dname.SetDnssecStatus(DnssecStatus.Secure);

            DnsResourceRecord cname = new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("other.example.org"));

            Assert.False(DnsClient.TryInheritSecureStatusFromSynthesizedDname(cname, [dname, cname]));
            Assert.NotEqual(DnssecStatus.Secure, cname.DnssecStatus);
        }
    }
}
