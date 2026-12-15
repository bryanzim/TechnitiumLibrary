using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsUriZoneFileEscapeTests
    {
        [Fact]
        public void ZoneFileTargetEscapesQuotesAndBackslashes()
        {
            DnsURIRecordData record = new DnsURIRecordData(10, 1, new Uri("https://example.com/a\"b\\c"));

            Assert.Equal("10 1 \"https://example.com/a\\\"b\\\\c\"", record.ToZoneFileEntry());
        }

        [Fact]
        public async Task FromZoneFileEntryAsyncParsesPriorityWeightAndUri()
        {
            string zone = "$ORIGIN example.com.\n_http._tcp URI 10 1 \"https://www.example.com/path\"\n";
            List<DnsResourceRecord> records = await ZoneFile.ReadZoneFileFromAsync(new StringReader(zone));

            DnsURIRecordData uri = Assert.IsType<DnsURIRecordData>(records[0].RDATA);
            Assert.Equal((ushort)10, uri.Priority);
            Assert.Equal((ushort)1, uri.Weight);
            Assert.Equal("https://www.example.com/path", uri.Uri.OriginalString);
        }

        [Fact]
        public void InvalidUtf8TargetIsRejectedOnTheWire()
        {
            // priority(2) + weight(2) + invalid UTF-8 continuation byte
            byte[] rdata = new byte[] { 0x00, 0x0A, 0x00, 0x01, 0x80 };

            DnsDatagram message = DnsWire.Read(MessageWithUriRData(rdata));

            Assert.NotNull(message.ParsingException);
        }

        static byte[] MessageWithUriRData(byte[] rdata)
        {
            byte[] name = new byte[] { 5, (byte)'_', (byte)'h', (byte)'t', (byte)'t', (byte)'p', 4, (byte)'_', (byte)'t', (byte)'c', (byte)'p', 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] wire = new byte[12 + name.Length + 4 + 2 + name.Length + 10 + rdata.Length];
            wire[5] = 1;
            wire[7] = 1;
            name.CopyTo(wire, 12);
            int questionType = 12 + name.Length;
            wire[questionType] = 0x01;
            wire[questionType + 1] = 0x00; // URI = 256
            wire[questionType + 3] = 1;
            int answer = questionType + 4;
            wire[answer] = 0xC0;
            wire[answer + 1] = 0x0C;
            wire[answer + 2] = 0x01;
            wire[answer + 3] = 0x00;
            wire[answer + 5] = 1;
            wire[answer + 10] = (byte)(rdata.Length >> 8);
            wire[answer + 11] = (byte)rdata.Length;
            rdata.CopyTo(wire, answer + 12);
            return wire;
        }
    }
}

