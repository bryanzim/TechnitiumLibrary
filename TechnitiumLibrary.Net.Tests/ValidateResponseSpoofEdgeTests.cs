using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // ValidateResponse spoof / validation edges: ID mismatch, QR=0, QTYPE/QCLASS mismatch.
    public sealed class ValidateResponseSpoofEdgeTests
    {
        [Fact]
        public void IdentifierMismatchIsSpoofed()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = Request(0x1234, question);
            DnsDatagram response = Response(0xABCD, true, question);

            DnsClientResponseSpoofedException ex = Assert.Throws<DnsClientResponseSpoofedException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: true));

            Assert.Contains("query ID mismatch", ex.Message);
        }

        [Fact]
        public void QueryBitNotSetIsValidationFailure()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram request = Request(7, question);
            DnsDatagram response = Response(7, false, question);

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false));

            Assert.Contains("QR flag", ex.Message);
        }

        [Fact]
        public void QtypeMismatchIsValidationFailure()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsQuestionRecord responseQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.AAAA, DnsClass.IN);
            DnsDatagram request = Request(7, requestQuestion);
            DnsDatagram response = Response(7, true, responseQuestion);

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false));

            Assert.Contains("QTYPE mismatch", ex.Message);
        }

        [Fact]
        public void QclassMismatchIsValidationFailure()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsQuestionRecord responseQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.CH);
            DnsDatagram request = Request(7, requestQuestion);
            DnsDatagram response = Response(7, true, responseQuestion);

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() =>
                DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false));

            Assert.Contains("QCLASS mismatch", ex.Message);
        }

        static DnsDatagram Request(ushort id, DnsQuestionRecord question)
        {
            return new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
        }

        static DnsDatagram Response(ushort id, bool isResponse, DnsQuestionRecord question)
        {
            return new DnsDatagram(id, isResponse, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [question]);
        }
    }
}
