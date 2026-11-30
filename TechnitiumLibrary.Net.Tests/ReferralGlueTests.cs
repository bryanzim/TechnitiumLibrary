using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralGlueTests
    {
        [Fact]
        public void BogusGlueIsNotUsable()
        {
            DnsResourceRecord glue = Address("ns.child.example", "192.0.2.10");
            glue.SetDnssecStatus(DnssecStatus.Bogus);

            Assert.False(NameServerAddress.IsUsableReferralGlue(glue, "ns.child.example", "child.example"));
        }

        [Fact]
        public void GlueOutsideTheNsOwnerBailiwickIsNotUsable()
        {
            DnsResourceRecord glue = Address("ns.evil.example", "192.0.2.10");
            glue.SetDnssecStatus(DnssecStatus.Insecure);

            Assert.False(NameServerAddress.IsUsableReferralGlue(glue, "ns.evil.example", "child.example"));
        }

        [Fact]
        public void InBailiwickSecureGlueIsUsable()
        {
            DnsResourceRecord glue = Address("ns.child.example", "192.0.2.10");
            glue.SetDnssecStatus(DnssecStatus.Secure);

            Assert.True(NameServerAddress.IsUsableReferralGlue(glue, "ns.child.example", "child.example"));
        }

        [Fact]
        public void GetNameServersSkipsBogusAndOutOfBailiwickGlue()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.child.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsResourceRecord ns = new DnsResourceRecord("child.example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.child.example"));
            DnsResourceRecord bogousGlue = Address("ns.child.example", "192.0.2.10");
            bogousGlue.SetDnssecStatus(DnssecStatus.Bogus);
            DnsResourceRecord outsider = Address("ns.evil.example", "198.51.100.10");
            outsider.SetDnssecStatus(DnssecStatus.Insecure);

            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, Dns.DnsResponseCode.NoError,
                [question], null, [ns], [bogousGlue, outsider]);

            System.Collections.Generic.List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(response, IPv6Mode.Disabled, false);

            Assert.Single(servers);
            Assert.Null(servers[0].IPEndPoint);
            Assert.Equal("ns.child.example", servers[0].Host);
        }

        static DnsResourceRecord Address(string name, string ip)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(ip)));
        }
    }
}
