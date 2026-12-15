using System;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpQuestionCountMismatchTests
    {
        [Fact]
        public void UdpFormatErrorWithEmptyQuestionIsTreatedAsSpoofed()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new[] { question });
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.FormatError, Array.Empty<DnsQuestionRecord>());

            Assert.Throws<DnsClientResponseSpoofedException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: true));
        }

        [Fact]
        public void TcpFormatErrorWithEmptyQuestionRemainsAllowed()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new[] { question });
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.FormatError, Array.Empty<DnsQuestionRecord>());

            DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false);
        }

        [Fact]
        public void TcpRefusedWithEmptyQuestionRemainsAllowed()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new[] { question });
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.Refused, Array.Empty<DnsQuestionRecord>());

            DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false);
        }

        [Fact]
        public void TcpNoErrorWithEmptyQuestionIsValidationFailure()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new[] { question });
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, Array.Empty<DnsQuestionRecord>());

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false));

            Assert.Contains("question count mismatch", ex.Message);
        }
    }
}
