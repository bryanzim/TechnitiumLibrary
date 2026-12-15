using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc1035DatagramTests
    {
        [Fact]
        public void RoundTripPreservesQuestionAndAnswer()
        {
            DnsDatagram message = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))]);

            DnsDatagram read = DnsWire.RoundTrip(message);

            Assert.Equal(0x1234, read.Identifier);
            Assert.True(read.IsResponse);
            Assert.True(read.AuthoritativeAnswer);
            Assert.True(read.RecursionDesired);
            Assert.Equal(DnsResponseCode.NoError, read.RCODE);
            Assert.Equal("www.example.com", read.Question[0].Name);
            Assert.Equal(DnsResourceRecordType.A, read.Question[0].Type);
            Assert.Equal("www.example.com", read.Answer[0].Name);
            Assert.Equal(300u, read.Answer[0].TTL);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)read.Answer[0].RDATA).Address);
        }

        [Fact]
        public void RoundTripPreservesALabelOctetAbove127()
        {
            byte[] wire = new byte[]
            {
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x00,
                0x00, 0x00,
                0x01, 0xC0, 0x00,
                0x00, 0x01,
                0x00, 0x01
            };

            DnsDatagram read = DnsWire.RoundTrip(DnsWire.Read(wire));

            Assert.Equal("\u00C0", read.Question[0].Name);
            Assert.Equal(0xC0, DnsWire.Write(read)[13]);
        }

        [Fact]
        public void RepeatedNameIsCompressedAndSurvivesTheRoundTrip()
        {
            DnsDatagram message = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.10")))]);

            byte[] wire = DnsWire.Write(message);

            Assert.Contains((byte)0xC0, wire);

            DnsDatagram read = DnsWire.Read(wire);
            Assert.Equal("www.example.com", read.Question[0].Name);
            Assert.Equal("www.example.com", read.Answer[0].Name);
        }

        [Fact]
        public void CompressionPointerMustPointBackward()
        {
            // Pointer at offset 12 whose target is 14 (forward into the message).
            byte[] wire = new byte[]
            {
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x00,
                0x00, 0x00,
                0xC0, 0x0E,
                0x00, 0x00
            };

            DnsDatagram message = DnsWire.Read(wire);
            DnsClientException ex = Assert.IsType<DnsClientException>(message.ParsingException);
            Assert.Contains("compression pointer", ex.Message);
        }

        [Fact]
        public void CompressionPointerToItselfIsRejected()
        {
            // Pointer at offset 12 whose target is also 12 (self-loop).
            byte[] wire = new byte[]
            {
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x00,
                0x00, 0x00,
                0xC0, 0x0C
            };

            DnsDatagram message = DnsWire.Read(wire);
            DnsClientException ex = Assert.IsType<DnsClientException>(message.ParsingException);
            Assert.Contains("compression pointer", ex.Message);
        }

        [Fact]
        public void NotifyOpcodeRoundTripsOnTheWire()
        {
            // RFC 1996: NOTIFY uses Opcode 4 with an SOA in Answer.
            DnsResourceRecord soa = new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 3600,
                new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 2026121501, 3600, 600, 86400, 300));
            DnsDatagram notify = new DnsDatagram(0x1996, false, DnsOpcode.Notify, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN)],
                [soa]);

            DnsDatagram read = DnsWire.RoundTrip(notify);

            Assert.Equal(DnsOpcode.Notify, read.OPCODE);
            Assert.Equal(0x1996, read.Identifier);
            Assert.False(read.IsResponse);
            Assert.True(read.AuthoritativeAnswer);
            Assert.Equal("example.com", read.Question[0].Name);
            Assert.Equal(DnsResourceRecordType.SOA, read.Question[0].Type);
            Assert.Single(read.Answer);
            Assert.Equal(2026121501u, ((DnsSOARecordData)read.Answer[0].RDATA).Serial);
        }

        [Fact]
        public void RdataLengthMustMatchRdlength()
        {
            byte[] wire = new byte[]
            {
                0x00, 0x01,
                0x84, 0x00,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x00,
                0x07, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 0x03, (byte)'c', (byte)'o', (byte)'m', 0x00,
                0x00, 0x01,
                0x00, 0x01,
                0xC0, 0x0C,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x05,
                192, 0, 2, 1
            };

            DnsDatagram message = DnsWire.Read(wire);
            DnsClientException ex = Assert.IsType<DnsClientException>(message.ParsingException);
            Assert.Contains("RDLENGTH", ex.Message);
        }

        [Fact]
        public void JoinMergesMultiMessageAxfrAnswersAndOpts()
        {
            DnsResourceRecord soa = new DnsResourceRecord("xfr.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.xfr.example", "hostmaster.xfr.example", 1, 3600, 600, 86400, 60));
            DnsResourceRecord ns = new DnsResourceRecord("xfr.example", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns.xfr.example"));
            DnsResourceRecord address = new DnsResourceRecord("www.xfr.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.80")));

            DnsDatagram first = new DnsDatagram(7, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("xfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)],
                [soa, ns],
                null,
                null,
                1232,
                EDnsHeaderFlags.None,
                [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData([1, 2, 3, 4, 5, 6, 7, 8]))]);

            DnsDatagram second = new DnsDatagram(7, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("xfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)],
                [address, soa],
                null,
                null,
                1232,
                EDnsHeaderFlags.None,
                [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData([9, 10, 11, 12, 13, 14, 15, 16]))]);

            first.NextDatagram = second;

            DnsDatagram joined = first.Join();

            Assert.Null(joined.NextDatagram);
            Assert.Equal(4, joined.Answer.Count);
            Assert.Equal(DnsResourceRecordType.SOA, joined.Answer[0].Type);
            Assert.Equal(DnsResourceRecordType.NS, joined.Answer[1].Type);
            Assert.Equal(DnsResourceRecordType.A, joined.Answer[2].Type);
            Assert.Equal(DnsResourceRecordType.SOA, joined.Answer[3].Type);
            Assert.Equal(IPAddress.Parse("192.0.2.80"), ((DnsARecordData)joined.Answer[2].RDATA).Address);
            Assert.NotNull(joined.EDNS);
            Assert.Equal(2, joined.EDNS.Options.Count);
        }

        [Fact]
        public void JoinWithoutANextDatagramReturnsTheSameMessage()
        {
            DnsDatagram single = new DnsDatagram(8, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("xfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)],
                [new DnsResourceRecord("xfr.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.xfr.example", "hostmaster.xfr.example", 1, 3600, 600, 86400, 60))]);

            Assert.Same(single, single.Join());
        }
    }
}
