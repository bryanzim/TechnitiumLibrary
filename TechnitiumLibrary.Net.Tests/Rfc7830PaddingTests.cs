using System;
using System.Linq;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 7830: EDNS(0) Padding Option.
    public sealed class Rfc7830PaddingTests
    {
        [Fact]
        public void CloneWithEDnsPaddingCapsToTheUdpPayloadSize()
        {
            DnsDatagram message = QueryWithEdns(1232);

            DnsDatagram padded = message.CloneWithEDnsPadding(64, 448);

            Assert.NotSame(message, padded);
            Assert.True(padded.HasEDnsOption(EDnsOptionCode.PADDING));
            Assert.True(padded.GetUncompressedSize() <= padded.EDNS.UdpPayloadSize);

            EDnsUnknownOptionData padding = (EDnsUnknownOptionData)padded.EDNS.Options.Single(option => option.Code == EDnsOptionCode.PADDING).Data;
            Assert.InRange(padding.Data.Length, 64, 447);
        }

        [Fact]
        public void CloneWithEDnsPaddingSkipsWhenPaddingIsAlreadyPresent()
        {
            DnsDatagram message = QueryWithEdns(1232, [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[32]))]);

            DnsDatagram result = message.CloneWithEDnsPadding();

            Assert.Same(message, result);
            Assert.Single(result.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);
        }

        [Fact]
        public void CloneWithEDnsPaddingIsANoOpWhenThereIsNoSpace()
        {
            // OPT is only attached when udpPayloadSize >= 512; ask for more padding than remaining room.
            DnsDatagram message = QueryWithEdns(512);

            int size = message.GetUncompressedSize();
            int available = 512 - (size + 4);
            Assert.True(available > 0);
            Assert.True(available < 500);

            DnsDatagram result = message.CloneWithEDnsPadding(500, 501);

            Assert.Same(message, result);
            Assert.False(result.HasEDnsOption(EDnsOptionCode.PADDING));
        }

        [Fact]
        public void CloneWithEDnsPaddingRequiresAnOptRecord()
        {
            DnsDatagram message = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            Assert.Throws<InvalidOperationException>(() => message.CloneWithEDnsPadding());
        }

        static DnsDatagram QueryWithEdns(ushort udpPayloadSize, EDnsOption[] options = null)
        {
            return new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: udpPayloadSize,
                options: options);
        }
    }
}
