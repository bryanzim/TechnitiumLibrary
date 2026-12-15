using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 9156 §3: NOERROR at an intermediate minimized name advances the zone cut
    public sealed class QnameMinimizationAdvanceTests
    {
        [Fact]
        public void IntermediateNoErrorAnswerAdvancesTheZoneCut()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            question.ZoneCut = "com";
            Assert.Equal("example.com", question.MinimizedName);
            Assert.Equal(DnsResourceRecordType.A, question.MinimizedType);

            DnsResourceRecord answer = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));

            Assert.Equal(QnameMinNoErrorAnswerAction.AdvanceZoneCut, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [answer]));
        }

        [Fact]
        public void FinalLabelAnswerIsFound()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            question.ZoneCut = "example.com";
            Assert.Equal("www.example.com", question.MinimizedName);
            Assert.Equal(DnsResourceRecordType.MX, question.MinimizedType);

            DnsResourceRecord answer = new DnsResourceRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN, 300, new DnsMXRecordData(10, "mail.example.com"));

            Assert.Equal(QnameMinNoErrorAnswerAction.FoundFinalAnswer, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [answer]));
        }

        [Fact]
        public void CoveringDnameIsTreatedAsAFinalAnswer()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            question.ZoneCut = "example.com";

            DnsResourceRecord dname = new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));

            Assert.Equal(QnameMinNoErrorAnswerAction.FoundFinalAnswer, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [dname]));
        }

        [Fact]
        public void IntermediateAnswerWithoutZoneCutTriesTheNextNameServer()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            Assert.Null(question.ZoneCut);

            DnsResourceRecord answer = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));

            Assert.Equal(QnameMinNoErrorAnswerAction.TryNextNameServer, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [answer]));
        }

        [Fact]
        public void AnEmptyAnswerTriesTheNextNameServer()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            question.ZoneCut = "com";

            Assert.Equal(QnameMinNoErrorAnswerAction.TryNextNameServer, DnsClient.ClassifyQnameMinNoErrorAnswer(question, []));
        }

        [Theory]
        [InlineData(DnsResourceRecordType.DS)]
        [InlineData(DnsResourceRecordType.AAAA)]
        public void IntermediateMinimizedTypeKeepsDsAndAaaa(DnsResourceRecordType type)
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", type, DnsClass.IN);
            question.ZoneCut = "com";

            Assert.Equal("example.com", question.MinimizedName);
            Assert.Equal(type, question.MinimizedType);
        }

        [Fact]
        public void AnUnderscoreLabelClearsTheZoneCut()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("_dmarc.example.com", DnsResourceRecordType.TXT, DnsClass.IN);
            question.ZoneCut = "example.com";

            Assert.Null(question.ZoneCut);
            Assert.Null(question.MinimizedName);
        }

        [Fact]
        public void MoreThanTenLabelsClearsTheZoneCut()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("a.b.c.d.e.f.g.h.i.j.k.example.com", DnsResourceRecordType.A, DnsClass.IN);
            question.ZoneCut = "c.d.e.f.g.h.i.j.k.example.com";

            Assert.Null(question.ZoneCut);
            Assert.Null(question.MinimizedName);
        }

        [Fact]
        public void ANonCoveringDnameIsNotAFinalAnswer()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN);
            question.ZoneCut = "example.com";

            DnsResourceRecord dname = new DnsResourceRecord("other.example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("example.net"));

            Assert.NotEqual(QnameMinNoErrorAnswerAction.FoundFinalAnswer, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [dname]));
            Assert.Equal(QnameMinNoErrorAnswerAction.AdvanceZoneCut, DnsClient.ClassifyQnameMinNoErrorAnswer(question, [dname]));
        }
    }
}
