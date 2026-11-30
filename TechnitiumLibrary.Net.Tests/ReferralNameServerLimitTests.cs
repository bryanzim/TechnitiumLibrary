using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ReferralNameServerLimitTests
    {
        static DnsResourceRecord Ns(string owner, string nameServer)
        {
            return new DnsResourceRecord(owner, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(nameServer));
        }

        static DnsResourceRecord A(string name, string address)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
        }

        static DnsDatagram Referral(IReadOnlyList<DnsResourceRecord> authority, IReadOnlyList<DnsResourceRecord> additional)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.child.example", DnsResourceRecordType.A, DnsClass.IN)], null, authority, additional);
        }

        [Fact]
        public void OversizedReferralIsLimitedToTheMaximumNumberOfNameServers()
        {
            List<DnsResourceRecord> authority = new List<DnsResourceRecord>();
            List<DnsResourceRecord> additional = new List<DnsResourceRecord>();

            for (int i = 0; i < 1000; i++)
            {
                authority.Add(Ns("child.example", "ns" + i + ".child.example"));
                additional.Add(A("ns" + i + ".child.example", "93.184.216.34"));
            }

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(Referral(authority, additional), IPv6Mode.Disabled, true);

            Assert.Equal(NameServerAddress.MaxReferralNameServers, servers.Count);
            Assert.Equal("ns0.child.example", servers[0].Host);
            Assert.Equal("ns" + (NameServerAddress.MaxReferralNameServers - 1) + ".child.example", servers[^1].Host);
        }

        [Fact]
        public void ReferralAtTheLimitKeepsEveryNameServer()
        {
            List<DnsResourceRecord> authority = new List<DnsResourceRecord>();
            List<DnsResourceRecord> additional = new List<DnsResourceRecord>();

            for (int i = 0; i < NameServerAddress.MaxReferralNameServers; i++)
            {
                authority.Add(Ns("child.example", "ns" + i + ".child.example"));
                additional.Add(A("ns" + i + ".child.example", "93.184.216.34"));
            }

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(Referral(authority, additional), IPv6Mode.Disabled, true);

            Assert.Equal(NameServerAddress.MaxReferralNameServers, servers.Count);
            Assert.All(servers, s => Assert.NotNull(s.IPEndPoint));
        }

        [Fact]
        public void RepeatedNsRecordsDoNotMultiplyTheGlue()
        {
            List<DnsResourceRecord> authority = new List<DnsResourceRecord>();
            List<DnsResourceRecord> additional = new List<DnsResourceRecord>();

            for (int i = 0; i < 500; i++)
                authority.Add(Ns("child.example", "ns.child.example"));

            additional.Add(A("ns.child.example", "93.184.216.34"));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(Referral(authority, additional), IPv6Mode.Disabled, true);

            Assert.Single(servers);
        }

        [Fact]
        public void GlueIsMatchedToItsNameServerCaseInsensitively()
        {
            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(
                Referral([Ns("child.example", "NS1.Child.Example"), Ns("child.example", "ns2.child.example")],
                         [A("ns1.CHILD.example", "93.184.216.34"), A("ns2.child.example", "8.8.8.8")]), IPv6Mode.Disabled, true);

            Assert.Equal(2, servers.Count);
            Assert.Equal("93.184.216.34", servers[0].IPEndPoint.Address.ToString());
            Assert.Equal("8.8.8.8", servers[1].IPEndPoint.Address.ToString());
        }

        [Fact]
        public void GlueForOtherNamesAndNonAddressRecordsIsIgnored()
        {
            DnsResourceRecord txt = new DnsResourceRecord("ns.child.example", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("x"));

            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(
                Referral([Ns("child.example", "ns.child.example")], [txt, A("other.child.example", "8.8.8.8"), A("ns.child.example", "93.184.216.34")]), IPv6Mode.Disabled, true);

            Assert.Single(servers);
            Assert.Equal("93.184.216.34", servers[0].IPEndPoint.Address.ToString());
        }

        [Fact]
        public void LargeAdditionalSectionIsProcessedQuickly()
        {
            List<DnsResourceRecord> authority = new List<DnsResourceRecord>();
            List<DnsResourceRecord> additional = new List<DnsResourceRecord>();

            for (int i = 0; i < NameServerAddress.MaxReferralNameServers; i++)
                authority.Add(Ns("child.example", "ns" + i + ".child.example"));

            for (int i = 0; i < 20000; i++)
                additional.Add(A("host" + i + ".child.example", "93.184.216.34"));

            Stopwatch sw = Stopwatch.StartNew();
            List<NameServerAddress> servers = NameServerAddress.GetNameServersFromResponse(Referral(authority, additional), IPv6Mode.Disabled, true);
            sw.Stop();

            Assert.Equal(NameServerAddress.MaxReferralNameServers, servers.Count);
            Assert.True(sw.Elapsed < System.TimeSpan.FromSeconds(2), "took " + sw.Elapsed);
        }
    }
}
