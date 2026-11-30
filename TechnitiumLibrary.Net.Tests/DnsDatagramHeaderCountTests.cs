using System;
using System.IO;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using IPAddress = System.Net.IPAddress;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsDatagramHeaderCountTests
    {
        // Each reference array sized for 65535 records is ~512 KB; four of them is ~2 MB. Parsing a tiny packet must stay far below that.
        const long MAX_ALLOCATED_BYTES = 256 * 1024;

        [Theory]
        [InlineData(65535, 0, 0, 0)]
        [InlineData(0, 65535, 0, 0)]
        [InlineData(0, 0, 65535, 0)]
        [InlineData(0, 0, 0, 65535)]
        [InlineData(65535, 65535, 65535, 65535)]
        [InlineData(1000, 0, 0, 0)]
        public void HugeHeaderCountsOnTwelveBytePacketAreRejectedWithoutLargeAllocations(ushort qd, ushort an, ushort ns, ushort ar)
        {
            byte[] wire = Header(qd, an, ns, ar);
            Assert.Equal(12, wire.Length);

            Warmup();

            long before = GC.GetAllocatedBytesForCurrentThread();
            DnsDatagram datagram = DnsDatagram.ReadFrom(new MemoryStream(wire, writable: false));
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(allocated < MAX_ALLOCATED_BYTES, "allocated " + allocated + " bytes parsing a 12 byte packet");

            Assert.NotNull(datagram.ParsingException);
            Assert.Empty(datagram.Question);
            Assert.Empty(datagram.Answer);
            Assert.Empty(datagram.Authority);
            Assert.Empty(datagram.Additional);
        }

        [Fact]
        public void CountsThatExceedRemainingBytesAreRejectedWithoutThrowing()
        {
            //QDCOUNT=1 but only 4 bytes follow the header; a question needs at least 5
            byte[] wire = Header(1, 0, 0, 0);
            Array.Resize(ref wire, 16);

            DnsDatagram datagram = DnsDatagram.ReadFrom(new MemoryStream(wire, writable: false));

            Assert.NotNull(datagram.ParsingException);
            Assert.Empty(datagram.Question);
        }

        [Fact]
        public void ValidQuestionIsKeptWhenLaterSectionCountIsInflated()
        {
            DnsDatagram query = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            byte[] wire = DnsWire.Write(query);
            wire[6] = 0xff; //ANCOUNT = 65535
            wire[7] = 0xff;

            Warmup();

            long before = GC.GetAllocatedBytesForCurrentThread();
            DnsDatagram datagram = DnsDatagram.ReadFrom(new MemoryStream(wire, writable: false));
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(allocated < MAX_ALLOCATED_BYTES, "allocated " + allocated + " bytes");
            Assert.NotNull(datagram.ParsingException);
            Assert.Single(datagram.Question);
            Assert.Equal("www.example.com", datagram.Question[0].Name);
            Assert.Empty(datagram.Answer);
        }

        [Fact]
        public void HugeCountsInsideAnOffsetStreamAreMeasuredFromTheCurrentPosition()
        {
            byte[] header = Header(65535, 0, 0, 0);
            byte[] wire = new byte[8 + header.Length];
            Array.Copy(header, 0, wire, 8, header.Length);

            MemoryStream stream = new MemoryStream(wire, writable: false);
            stream.Position = 8;

            Warmup();

            long before = GC.GetAllocatedBytesForCurrentThread();
            DnsDatagram datagram = DnsDatagram.ReadFrom(stream);
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(allocated < MAX_ALLOCATED_BYTES, "allocated " + allocated + " bytes");
            Assert.NotNull(datagram.ParsingException);
        }

        [Fact]
        public void WellFormedDatagramWithSeveralRecordsStillParses()
        {
            DnsResourceRecord[] answers =
            [
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("8.8.8.8"))),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("8.8.4.4"))),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.AAAA, DnsClass.IN, 60, new DnsAAAARecordData(IPAddress.Parse("2001:4860:4860::8888")))
            ];

            DnsResourceRecord ns = new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, 60, new DnsNSRecordData("ns1.example.com"));
            DnsResourceRecord glue = new DnsResourceRecord("ns1.example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("1.1.1.1")));

            DnsDatagram response = new DnsDatagram(9, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN)], answers, [ns], [glue]);

            DnsDatagram parsed = DnsWire.RoundTrip(response);

            Assert.Null(parsed.ParsingException);
            Assert.Single(parsed.Question);
            Assert.Equal(3, parsed.Answer.Count);
            Assert.Single(parsed.Authority);
            Assert.Single(parsed.Additional);
        }

        static byte[] Header(ushort qd, ushort an, ushort ns, ushort ar)
        {
            byte[] wire = new byte[12];

            wire[0] = 0x12; //ID
            wire[1] = 0x34;
            wire[2] = 0x81; //QR=1, RD=1
            wire[3] = 0x80; //RA=1

            wire[4] = (byte)(qd >> 8);
            wire[5] = (byte)qd;
            wire[6] = (byte)(an >> 8);
            wire[7] = (byte)an;
            wire[8] = (byte)(ns >> 8);
            wire[9] = (byte)ns;
            wire[10] = (byte)(ar >> 8);
            wire[11] = (byte)ar;

            return wire;
        }

        static void Warmup()
        {
            //JIT the parse path so one-time allocations are not counted
            DnsDatagram.ReadFrom(new MemoryStream(Header(1, 0, 0, 0), writable: false));
        }
    }
}
