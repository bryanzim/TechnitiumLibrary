using System;
using System.Linq;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc6891EdnsTests
    {
        [Fact]
        public void RoundTripPreservesPayloadSizeAndDnssecOk()
        {
            DnsDatagram message = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: 1232,
                ednsFlags: EDnsHeaderFlags.DNSSEC_OK);

            DnsDatagram read = DnsWire.RoundTrip(message);

            Assert.True(read.DnssecOk);
            Assert.NotNull(read.EDNS);
            Assert.Equal((ushort)1232, read.EDNS.UdpPayloadSize);
            Assert.Empty(read.EDNS.Options);
        }

        [Fact]
        public void OptionLengthMustMatchItsValue()
        {
            byte[] wire = new byte[]
            {
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x01,
                0x00, 0x00,
                0x00, 0x00,
                0x00, 0x01,
                0x00,
                0x00, 0x01,
                0x00, 0x01,
                0x00,
                0x00, 0x29,
                0x01, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x09,
                0x00, 0x09,
                0x00, 0x05,
                0x00, 0x00, 0x00, 0x01, 0xFF
            };

            DnsDatagram message = DnsWire.Read(wire);
            DnsClientException ex = Assert.IsType<DnsClientException>(message.ParsingException);
            Assert.Contains("option length", ex.Message);
        }

        [Fact]
        public void ASecondOptRecordIsAFormatError()
        {
            DnsResourceRecord opt = DnsDatagramEdns.GetOPTFor(1232, DnsResponseCode.NoError, 0, EDnsHeaderFlags.None, null);

            FormatException ex = Assert.Throws<FormatException>(() => DnsDatagramEdns.ReadOPTFrom([opt, opt], DnsResponseCode.NoError));
            Assert.Contains("more than one OPT", ex.Message);
        }

        [Fact]
        public void GetOptForAndReadOptFromRoundTripVersionAndExtendedRcode()
        {
            DnsResourceRecord opt = DnsDatagramEdns.GetOPTFor(1232, DnsResponseCode.BADVERS, version: 1, EDnsHeaderFlags.DNSSEC_OK, null);
            DnsDatagramEdns edns = DnsDatagramEdns.ReadOPTFrom(opt, DnsResponseCode.NoError);

            Assert.Equal((ushort)1232, edns.UdpPayloadSize);
            Assert.Equal(DnsResponseCode.BADVERS, edns.ExtendedRCODE);
            Assert.Equal((byte)1, edns.Version);
            Assert.Equal(EDnsHeaderFlags.DNSSEC_OK, edns.Flags);
        }

        [Fact]
        public void ReadOptFromIgnoresNonRootOwnerOpt()
        {
            DnsResourceRecord rootOpt = DnsDatagramEdns.GetOPTFor(1232, DnsResponseCode.NoError, 0, EDnsHeaderFlags.None, null);
            DnsResourceRecord nonRootOpt = new DnsResourceRecord("example.com", DnsResourceRecordType.OPT, (DnsClass)1232, 0, DnsOPTRecordData.Empty);

            DnsDatagramEdns edns = DnsDatagramEdns.ReadOPTFrom([nonRootOpt, rootOpt], DnsResponseCode.NoError);

            Assert.NotNull(edns);
            Assert.Equal((ushort)1232, edns.UdpPayloadSize);

            Assert.Null(DnsDatagramEdns.ReadOPTFrom([nonRootOpt], DnsResponseCode.NoError));
        }

        [Fact]
        public void OpaqueTcpKeepaliveAndChainRoundTripAsUnknownOptionData()
        {
            // RFC 7828 / RFC 7901: codes exist; values stay opaque (EDnsUnknownOptionData).
            byte[] keepalive = [0x00, 0x78]; // 120 × 100ms
            byte[] chainClosest = [0x07, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 0x03, (byte)'c', (byte)'o', (byte)'m', 0x00];

            DnsDatagram message = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: 1232,
                options:
                [
                    new EDnsOption(EDnsOptionCode.EDNS_TCP_KEEPALIVE, new EDnsUnknownOptionData(keepalive)),
                    new EDnsOption(EDnsOptionCode.CHAIN, new EDnsUnknownOptionData(chainClosest))
                ]);

            DnsDatagram read = DnsWire.RoundTrip(message);

            Assert.Equal(2, read.EDNS.Options.Count);

            EDnsOption keepaliveOption = read.EDNS.Options.Single(option => option.Code == EDnsOptionCode.EDNS_TCP_KEEPALIVE);
            Assert.IsType<EDnsUnknownOptionData>(keepaliveOption.Data);
            Assert.Equal(keepalive, ((EDnsUnknownOptionData)keepaliveOption.Data).Data);

            EDnsOption chainOption = read.EDNS.Options.Single(option => option.Code == EDnsOptionCode.CHAIN);
            Assert.IsType<EDnsUnknownOptionData>(chainOption.Data);
            Assert.Equal(chainClosest, ((EDnsUnknownOptionData)chainOption.Data).Data);
        }

        [Fact]
        public void OptionsCloneRequiresAnExistingOptRecord()
        {
            DnsDatagram message = QueryWithoutEdns();

            Assert.Null(message.EDNS);
            Assert.Throws<InvalidOperationException>(() => message.CloneWithEDns(Array.Empty<EDnsOption>()));
        }

        [Fact]
        public void PayloadCloneAddsAnOptRecordWhenTheDatagramHasNone()
        {
            DnsResourceRecord glue = new DnsResourceRecord("ns.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsDatagram message = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)],
                additional: [glue]);

            DnsDatagram cloned = message.CloneWithEDns(1232, DnsResponseCode.NoError, 0, EDnsHeaderFlags.DNSSEC_OK, [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(60))]);
            DnsDatagram read = DnsWire.RoundTrip(cloned);

            Assert.True(read.DnssecOk);
            Assert.Equal((ushort)1232, read.EDNS.UdpPayloadSize);
            Assert.Equal(EDnsOptionCode.EDNS_EXPIRE, read.EDNS.Options[0].Code);
            Assert.Equal((uint)60, ((EDnsExpireOptionData)read.EDNS.Options[0].Data).Expire);
            Assert.Contains(read.Additional, record => (record.Type == DnsResourceRecordType.A) && (record.Name == "ns.example"));
        }

        static DnsDatagram QueryWithoutEdns()
        {
            return new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }
    }
}
