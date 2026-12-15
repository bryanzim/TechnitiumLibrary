using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 7766: DNS over TCP uses a 16-bit length prefix; messages larger than 65535 octets are truncated (TC).
    public sealed class TcpLengthPrefixFramingTests
    {
        [Fact]
        public async Task WriteToTcpAsyncPrefixesTheMessageLength()
        {
            DnsDatagram message = Query();

            using (MemoryStream stream = new MemoryStream())
            {
                await message.WriteToTcpAsync(stream);

                stream.Position = 0;
                ushort length = DnsDatagram.ReadUInt16NetworkOrder(stream);
                Assert.Equal(stream.Length - 2, length);

                byte[] body = new byte[length];
                Assert.Equal(length, stream.Read(body, 0, body.Length));
                Assert.Equal(DnsWire.Write(message), body);
            }
        }

        [Fact]
        public async Task ReadFromTcpAsyncConsumesTheLengthPrefix()
        {
            DnsDatagram message = Query();

            using (MemoryStream stream = new MemoryStream())
            {
                await message.WriteToTcpAsync(stream);
                stream.Position = 0;

                DnsDatagram read = await DnsDatagram.ReadFromTcpAsync(stream);
                Assert.Equal(message.Identifier, read.Identifier);
                Assert.Equal(message.Question[0].Name, read.Question[0].Name);
                Assert.Equal(stream.Length, stream.Position);
            }
        }

        [Fact]
        public async Task ChainedNextDatagramIsWrittenAsSeparateFramedMessages()
        {
            DnsDatagram first = Answer(1, "a.example.com");
            DnsDatagram second = Answer(1, "b.example.com");
            first.NextDatagram = second;

            using (MemoryStream stream = new MemoryStream())
            {
                await first.WriteToTcpAsync(stream);
                stream.Position = 0;

                DnsDatagram readFirst = await DnsDatagram.ReadFromTcpAsync(stream);
                DnsDatagram readSecond = await DnsDatagram.ReadFromTcpAsync(stream);

                Assert.Equal("a.example.com", readFirst.Answer[0].Name);
                Assert.Equal("b.example.com", readSecond.Answer[0].Name);
                Assert.Equal(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)readFirst.Answer[0].RDATA).Address);
                Assert.Equal(stream.Length, stream.Position);
            }
        }

        [Fact]
        public async Task MessagesLargerThan64KiBAreTruncatedWithTc()
        {
            List<DnsResourceRecord> answers = new List<DnsResourceRecord>();
            string huge = new string('x', 200);
            for (int i = 0; i < 400; i++)
                answers.Add(new DnsResourceRecord("r" + i + ".example.com", DnsResourceRecordType.TXT, DnsClass.IN, 60, new DnsTXTRecordData(huge)));

            DnsDatagram oversized = new DnsDatagram(7, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.TXT, DnsClass.IN)],
                answers);

            Assert.True(oversized.GetUncompressedSize() > ushort.MaxValue);

            using (MemoryStream stream = new MemoryStream())
            {
                await oversized.WriteToTcpAsync(stream);
                stream.Position = 0;

                DnsDatagram truncated = await DnsDatagram.ReadFromTcpAsync(stream);
                Assert.True(truncated.Truncation);
                Assert.Empty(truncated.Answer);
                Assert.Equal(oversized.Identifier, truncated.Identifier);
                Assert.True(stream.Length - 2 <= ushort.MaxValue);
            }
        }

        static DnsDatagram Query()
        {
            return new DnsDatagram(0x7766, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }

        static DnsDatagram Answer(ushort id, string owner)
        {
            return new DnsDatagram(id, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(owner, DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1")))]);
        }
    }
}
