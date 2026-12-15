using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZoneFileWriteRoundTripTests
    {
        [Fact]
        public async Task WriteZoneFileToAsyncRoundTripsCommonRecords()
        {
            List<DnsResourceRecord> records =
            [
                new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 3600, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 2026121501, 3600, 600, 86400, 300)),
                new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 3600, new DnsNSRecordData("ns.example.com")),
                new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("example.com")),
                new DnsResourceRecord("example.com", DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(IPAddress.Parse("2001:db8::1"))),
                new DnsResourceRecord("example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("v=spf1 -all")),
                new DnsResourceRecord("_http._tcp.example.com", DnsResourceRecordType.URI, DnsClass.IN, 300, new DnsURIRecordData(10, 1, new System.Uri("https://www.example.com/path"))),
                new DnsResourceRecord("aname.example.com", DnsResourceRecordType.ANAME, DnsClass.IN, 300, new DnsANAMERecordData("target.example.net")),
                new DnsResourceRecord("alias.example.com", DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"))
            ];

            StringWriter writer = new StringWriter();
            await ZoneFile.WriteZoneFileToAsync(writer, "example.com", records);

            List<DnsResourceRecord> read = await ZoneFile.ReadZoneFileFromAsync(new StringReader(writer.ToString()));

            Assert.Equal(records.Count, read.Count);
            Assert.Equal(DnsResourceRecordType.SOA, read[0].Type);
            Assert.Contains(read, record => record.Type == DnsResourceRecordType.NS);
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.A) && ((DnsARecordData)record.RDATA).Address.Equals(IPAddress.Parse("192.0.2.1")));
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.CNAME) && ((DnsCNAMERecordData)record.RDATA).Domain == "example.com");
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.AAAA) && ((DnsAAAARecordData)record.RDATA).Address.Equals(IPAddress.Parse("2001:db8::1")));
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.URI) && ((DnsURIRecordData)record.RDATA).Priority == 10);
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.ANAME) && ((DnsANAMERecordData)record.RDATA).Domain == "target.example.net");
            Assert.Contains(read, record => (record.Type == DnsResourceRecordType.ALIAS) && (((DnsALIASRecordData)record.RDATA).Type == DnsResourceRecordType.A) && ((DnsALIASRecordData)record.RDATA).Domain == "target.example.net");
        }

        [Fact]
        public async Task WriteZoneFileToAsyncEmitsOriginAndOrdersSoaThenNs()
        {
            List<DnsResourceRecord> records =
            [
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 3600, new DnsNSRecordData("ns.example.com")),
                new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 3600, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 300))
            ];

            StringWriter writer = new StringWriter();
            await ZoneFile.WriteZoneFileToAsync(writer, "example.com", records);
            string text = writer.ToString();

            Assert.StartsWith("$ORIGIN example.com.", text.TrimStart());
            int soa = text.IndexOf("SOA");
            int ns = text.IndexOf("NS");
            int address = text.IndexOf("192.0.2.1");
            Assert.True(soa >= 0 && ns > soa && address > ns);
        }
    }
}
