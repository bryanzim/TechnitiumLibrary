using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Validating resolve / DNSKEY·DS fetches set CD+DO; unsigned DoH/DoQ force wire ID 0 then restore.
    public sealed class DnsClientDnssecRequestFlagTests
    {
        [Fact]
        public void CheckingDisabledDnssecRequestSetsCdAndDo()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = DnsClient.CreateCheckingDisabledDnssecRequest(question, 1232);

            Assert.True(request.CheckingDisabled);
            Assert.True(request.DnssecOk);
            Assert.Equal(1232, request.EDNS.UdpPayloadSize);
            Assert.False(request.IsResponse);
            Assert.True(request.RecursionDesired);
        }

        [Theory]
        [InlineData(DnsTransportProtocol.Https)]
        [InlineData(DnsTransportProtocol.Quic)]
        public void UnsignedHttpsAndQuicQueriesForceIdentifierZero(DnsTransportProtocol protocol)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0xABCD, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            ushort original = request.Identifier;

            DnsClient.AssignUnsignedQueryIdentifier(request, protocol);

            Assert.Equal(0, request.Identifier);

            // Caller restores the original ID onto the response (production InternalResolveAsync).
            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question]);
            response.SetIdentifier(original);
            Assert.Equal(original, response.Identifier);
        }

        [Fact]
        public void UnsignedUdpKeepsANonZeroIdentifier()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);

            DnsClient.AssignUnsignedQueryIdentifier(request, DnsTransportProtocol.Udp);

            Assert.NotEqual(0, request.Identifier);
        }
    }
}
