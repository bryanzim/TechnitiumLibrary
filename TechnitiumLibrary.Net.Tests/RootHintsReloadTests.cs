using System.Collections.Generic;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    [Collection("RootHints")]
    public sealed class RootHintsReloadTests
    {
        private static DnsResourceRecord Ns(string server)
        {
            return new DnsResourceRecord("", DnsResourceRecordType.NS, DnsClass.IN, 3600000, new DnsNSRecordData(server));
        }

        private static DnsResourceRecord A(string name, string ip)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 3600000, new DnsARecordData(IPAddress.Parse(ip)));
        }

        private static DnsResourceRecord Aaaa(string name, string ip)
        {
            return new DnsResourceRecord(name, DnsResourceRecordType.AAAA, DnsClass.IN, 3600000, new DnsAAAARecordData(IPAddress.Parse(ip)));
        }

        [Fact]
        public void ParsingAFileWithNoGlueYieldsEmptyLists()
        {
            DnsClient.ParseRootHints(new List<DnsResourceRecord> { Ns("a.root-servers.net") }, out var v4, out var v6);

            Assert.Empty(v4);
            Assert.Empty(v6);

            DnsClient.ParseRootHints(new List<DnsResourceRecord>(), out v4, out v6);

            Assert.Empty(v4);
            Assert.Empty(v6);
        }

        [Fact]
        public void EmptyParsedHintsKeepTheExistingLists()
        {
            IReadOnlyList<NameServerAddress> oldV4 = DnsClient.IPv4RootHints;
            IReadOnlyList<NameServerAddress> oldV6 = DnsClient.IPv6RootHints;
            Assert.NotEmpty(oldV4);
            Assert.NotEmpty(oldV6);

            DnsClient.ApplyRootHints(new List<NameServerAddress>(), new List<NameServerAddress>());
            DnsClient.ApplyRootHints(null, null);

            Assert.Same(oldV4, DnsClient.IPv4RootHints);
            Assert.Same(oldV6, DnsClient.IPv6RootHints);
        }

        [Fact]
        public void ANonEmptyFamilyReplacesOnlyThatFamily()
        {
            IReadOnlyList<NameServerAddress> oldV4 = DnsClient.IPv4RootHints;
            IReadOnlyList<NameServerAddress> oldV6 = DnsClient.IPv6RootHints;

            try
            {
                DnsClient.ParseRootHints(new List<DnsResourceRecord> { Ns("x.root-test.example"), A("x.root-test.example", "192.0.2.53") }, out var v4, out var v6);

                Assert.Single(v4);
                Assert.Empty(v6);

                DnsClient.ApplyRootHints(v4, v6);

                Assert.Same(v4, DnsClient.IPv4RootHints);
                Assert.Same(oldV6, DnsClient.IPv6RootHints);

                DnsClient.ParseRootHints(new List<DnsResourceRecord> { Ns("x.root-test.example"), Aaaa("x.root-test.example", "2001:db8::53") }, out v4, out v6);
                DnsClient.ApplyRootHints(v4, v6);

                Assert.Same(v6, DnsClient.IPv6RootHints);
                Assert.Single(DnsClient.IPv4RootHints);
            }
            finally
            {
                DnsClient.ApplyRootHints(oldV4, oldV6);
            }
        }
    }
}
