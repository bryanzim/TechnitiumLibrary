using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc7871ClientSubnetTests
    {
        [Fact]
        public void RoundTripClearsBitsOutsideTheSourcePrefix()
        {
            EDnsOption[] options = [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(20, 0, IPAddress.Parse("192.0.2.255"))];
            DnsDatagram message = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: 1232,
                options: options);

            EDnsClientSubnetOptionData ecs = DnsWire.RoundTrip(message).GetEDnsClientSubnetOption();

            Assert.NotNull(ecs);
            Assert.Equal((byte)20, ecs.SourcePrefixLength);
            Assert.Equal((byte)0, ecs.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("192.0.0.0"), ecs.Address);
        }

        [Fact]
        public void ValidateResponseShadowHidesUnexpectedEcsInTheResponse()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [question],
                udpPayloadSize: 1232);
            DnsDatagram response = new DnsDatagram(9, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [question],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, 24, IPAddress.Parse("192.0.2.0"))]);

            Assert.Null(request.GetEDnsClientSubnetOption());
            Assert.NotNull(response.GetEDnsClientSubnetOption());

            DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false);

            Assert.Null(response.GetEDnsClientSubnetOption());
            EDnsClientSubnetOptionData wireEcs = response.GetEDnsClientSubnetOption(noShadow: true);
            Assert.NotNull(wireEcs);
            Assert.Equal((byte)24, wireEcs.SourcePrefixLength);
            Assert.Equal(IPAddress.Parse("192.0.2.0"), wireEcs.Address);
        }

        [Fact]
        public void ValidateResponseRejectsAnIncompatibleEcsResponse()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [question],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, 0, IPAddress.Parse("192.0.2.10"))]);
            DnsDatagram response = new DnsDatagram(9, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [question],
                udpPayloadSize: 1232,
                options: [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, 24, IPAddress.Parse("198.51.100.0"))]);

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false));

            Assert.Contains("EDNS Client Subnet option mismatch", ex.Message);
        }
    }
}
