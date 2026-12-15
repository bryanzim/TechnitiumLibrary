using System;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class QnameCaseValidationTests
    {
        static void Validate(DnsQuestionRecord requestQuestion, DnsQuestionRecord responseQuestion)
        {
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new[] { requestQuestion });
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, new[] { responseQuestion });
            DnsClientConnection.ValidateResponseForTests(request, response, udpTransport: false);
        }

        [Fact]
        public void FoldedQNameIsAcceptedWhenCaseWasNotRandomized()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("ExAmPle.CoM", DnsResourceRecordType.A, DnsClass.IN);
            DnsQuestionRecord responseQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);

            Assert.False(requestQuestion.IsNameCaseRandomized);
            Validate(requestQuestion, responseQuestion);

            requestQuestion.ZoneCut = "com";
            Assert.Equal("com", requestQuestion.ZoneCut);
            Validate(requestQuestion, responseQuestion);
        }

        [Fact]
        public void FoldedQNameIsRejectedWhenCaseWasRandomized()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("ExAmPle.CoM", DnsResourceRecordType.A, DnsClass.IN);
            requestQuestion.IsNameCaseRandomized = true;
            DnsQuestionRecord folded = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsQuestionRecord exact = new DnsQuestionRecord("ExAmPle.CoM", DnsResourceRecordType.A, DnsClass.IN);

            DnsClientResponseValidationException ex = Assert.Throws<DnsClientResponseValidationException>(() => Validate(requestQuestion, folded));
            Assert.Contains("QNAME", ex.Message);
            Validate(requestQuestion, exact);

            requestQuestion.ZoneCut = "com";
            Assert.Equal("ExAmPle.CoM", requestQuestion.MinimizedName);
            ex = Assert.Throws<DnsClientResponseValidationException>(() => Validate(requestQuestion, folded));
            Assert.Contains("QNAME", ex.Message);
            Validate(requestQuestion, exact);
        }

        [Fact]
        public void RandomizeNameMarksTheQuestionAndNormalizeClearsIt()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            Assert.False(question.IsNameCaseRandomized);

            question.RandomizeName();
            Assert.True(question.IsNameCaseRandomized);

            DnsQuestionRecord clone = question.Clone();
            Assert.True(clone.IsNameCaseRandomized);

            question.NormalizeName();
            Assert.False(question.IsNameCaseRandomized);
            Assert.Equal("example.com", question.Name);
        }

        // RFC 9156: intermediate QNAME minimization — MinimizedName/MinimizedType differ from Name/Type.
        [Fact]
        public void IntermediateMinimizedResponseIsAccepted()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            requestQuestion.ZoneCut = "com";
            Assert.Equal("example.com", requestQuestion.MinimizedName);
            Assert.Equal(DnsResourceRecordType.A, requestQuestion.MinimizedType);

            DnsQuestionRecord responseQuestion = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            Validate(requestQuestion, responseQuestion);
        }

        [Fact]
        public void IntermediateMinimizedResponseRejectsOriginalQnameAndType()
        {
            DnsQuestionRecord requestQuestion = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            requestQuestion.ZoneCut = "com";
            Assert.Equal("example.com", requestQuestion.MinimizedName);
            Assert.Equal(DnsResourceRecordType.A, requestQuestion.MinimizedType);

            DnsQuestionRecord originalEcho = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            DnsClientResponseValidationException qnameEx = Assert.Throws<DnsClientResponseValidationException>(() => Validate(requestQuestion, originalEcho));
            Assert.Contains("QNAME", qnameEx.Message);

            DnsQuestionRecord wrongType = new DnsQuestionRecord("example.com", DnsResourceRecordType.MX, DnsClass.IN);
            DnsClientResponseValidationException qtypeEx = Assert.Throws<DnsClientResponseValidationException>(() => Validate(requestQuestion, wrongType));
            Assert.Contains("QTYPE", qtypeEx.Message);

            DnsQuestionRecord wrongName = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            DnsClientResponseValidationException wrongNameEx = Assert.Throws<DnsClientResponseValidationException>(() => Validate(requestQuestion, wrongName));
            Assert.Contains("QNAME", wrongNameEx.Message);
        }
    }
}
