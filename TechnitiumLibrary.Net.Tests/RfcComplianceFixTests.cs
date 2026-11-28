using System;
using System.IO;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RfcComplianceFixTests
    {
        [Fact]
        public void NetworkAddressClearsHostBitsOutsideThePrefix()
        {
            Assert.Equal(IPAddress.Parse("192.168.1.0"), IPAddress.Parse("192.168.1.255").GetNetworkAddress(24));
            Assert.Equal(IPAddress.Parse("0.0.0.0"), IPAddress.Parse("192.0.2.1").GetNetworkAddress(0));
            Assert.Equal(IPAddress.Parse("2001:db8::"), IPAddress.Parse("2001:db8::1").GetNetworkAddress(32));
        }

        [Fact]
        public void AplPadsTruncatedAfdOctetsWithZeros()
        {
            // RFC 3123: missing AFD octets are treated as zero. Prefix 32 keeps the fourth octet.
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.APL, new byte[] { 0x00, 0x01, 32, 0x03, 0xC0, 0xA8, 0x01 }));

            Assert.Null(message.ParsingException);

            DnsAPLRecordData.APItem item = null;
            foreach (DnsAPLRecordData.APItem apItem in ((DnsAPLRecordData)message.Answer[0].RDATA).APItems)
                item = apItem;

            Assert.Equal(IPAddress.Parse("192.168.1.0"), item.NetworkAddress.Address);
            Assert.Equal((byte)32, item.NetworkAddress.PrefixLength);
        }

        [Fact]
        public void EdnsClientSubnetLengthUsesOnlyThePrefixOctets()
        {
            EDnsClientSubnetOptionData ecs = new EDnsClientSubnetOptionData(20, 0, IPAddress.Parse("192.0.2.255"));

            Assert.Equal(7, ecs.UncompressedLength);

            using (MemoryStream stream = new MemoryStream())
            {
                ecs.WriteTo(stream);
                Assert.Equal(2 + 7, stream.Length);
            }
        }

        [Fact]
        public void EdnsClientSubnetRejectsAnOversizedPrefix()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new EDnsClientSubnetOptionData(33, 0, IPAddress.Parse("192.0.2.1")));
            Assert.Throws<ArgumentOutOfRangeException>(() => new EDnsClientSubnetOptionData(129, 0, IPAddress.Parse("2001:db8::1")));
        }

        [Fact]
        public void ReadUInt48IgnoresUninitializedHighBytes()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }))
            {
                Assert.Equal(0x0000010203040506UL, DnsDatagram.ReadUInt48NetworkOrder(stream));
            }
        }

        [Fact]
        public void CaaTagMustIncludeALetterAndOnlyAllowedCharacters()
        {
            Assert.Throws<DnsClientException>(() => new DnsCAARecordData(0, "123", "example.com"));
            Assert.Throws<DnsClientException>(() => new DnsCAARecordData(0, "issue_wild", "example.com"));
            Assert.Equal("issuewild", new DnsCAARecordData(0, "IssueWild", "example.com").Tag);
        }

        [Fact]
        public void NsecCanonicalOrderTreatsTheRootAsZeroLabels()
        {
            Assert.True(DnsNSECRecordData.CanonicalComparison("", "example.com") < 0);
            Assert.True(DnsNSECRecordData.CanonicalComparison("example.com", "") > 0);
            Assert.Equal(0, DnsNSECRecordData.CanonicalComparison("", ""));
            Assert.True(DnsNSECRecordData.IsDomainCovered("aaa", "", "bbb"));
            Assert.False(DnsNSECRecordData.IsDomainCovered("zzz", "", "aaa"));
        }

        [Fact]
        public void EmptyRdataRoundTripsAsAZeroLengthField()
        {
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.TXT, Array.Empty<byte>()));
            Assert.Null(message.ParsingException);
            Assert.Equal(0, message.Answer[0].RDATA.RDLENGTH);

            DnsDatagram roundTrip = DnsWire.RoundTrip(message);
            Assert.Null(roundTrip.ParsingException);
            Assert.Equal(0, roundTrip.Answer[0].RDATA.RDLENGTH);
            Assert.Empty(((DnsTXTRecordData)roundTrip.Answer[0].RDATA).GetCharacterStrings());
        }

        [Fact]
        public void BinaryLengthEncodingClearsUnusedHighOctets()
        {
            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                writer.WriteLength(300);
                stream.Position = 0;

                Assert.Equal(300, reader.ReadLength());
            }
        }

        static byte[] MessageWithRData(DnsResourceRecordType type, byte[] rdata)
        {
            byte[] name = new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] wire = new byte[12 + name.Length + 4 + 2 + name.Length + 10 + rdata.Length];
            wire[5] = 1;
            wire[7] = 1;
            name.CopyTo(wire, 12);
            int questionType = 12 + name.Length;
            wire[questionType + 1] = 1;
            wire[questionType + 3] = 1;
            int answer = questionType + 4;
            wire[answer] = 0xC0;
            wire[answer + 1] = 0x0C;
            wire[answer + 2] = (byte)((ushort)type >> 8);
            wire[answer + 3] = (byte)type;
            wire[answer + 5] = 1;
            wire[answer + 10] = (byte)(rdata.Length >> 8);
            wire[answer + 11] = (byte)rdata.Length;
            rdata.CopyTo(wire, answer + 12);
            return wire;
        }
    }
}
