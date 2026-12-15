using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // CNAME hop budget / loop detection returns SERVFAIL when MAX_CNAME_HOPS is exceeded.
    public sealed class DnsClientCnameHopTests
    {
        [Fact]
        public async Task CnameLoopReturnsServFail()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("a.example", DnsResourceRecordType.A, DnsClass.IN);

            DnsDatagram result = await DnsClient.ResolveQueryAsync(question, q =>
            {
                if (q.Name == "a.example")
                    return Task.FromResult((DnsDatagram)CnameOnly("a.example", "b.example"));
                if (q.Name == "b.example")
                    return Task.FromResult((DnsDatagram)CnameOnly("b.example", "a.example"));

                return Task.FromResult<DnsDatagram>(null);
            });

            Assert.Equal(DnsResponseCode.ServerFailure, result.RCODE);
        }

        [Fact]
        public async Task ExceedingMaxCnameHopsReturnsServFail()
        {
            Assert.Equal(16, DnsClient.MAX_CNAME_HOPS);

            DnsQuestionRecord question = new DnsQuestionRecord("n0.example", DnsResourceRecordType.A, DnsClass.IN);

            DnsDatagram result = await DnsClient.ResolveQueryAsync(question, q =>
            {
                if (!q.Name.StartsWith("n") || !q.Name.EndsWith(".example"))
                    return Task.FromResult<DnsDatagram>(null);

                string label = q.Name.Substring(0, q.Name.Length - ".example".Length);
                if (!int.TryParse(label.Substring(1), out int index))
                    return Task.FromResult<DnsDatagram>(null);

                return Task.FromResult((DnsDatagram)CnameOnly(q.Name, "n" + (index + 1) + ".example"));
            });

            Assert.Equal(DnsResponseCode.ServerFailure, result.RCODE);
        }

        [Fact]
        public async Task ShortCnameChainResolvesToFinalAnswer()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN);

            DnsDatagram result = await DnsClient.ResolveQueryAsync(question, q =>
            {
                if (q.Name == "www.example")
                    return Task.FromResult((DnsDatagram)CnameOnly("www.example", "cdn.example"));
                if (q.Name == "cdn.example")
                    return Task.FromResult((DnsDatagram)Address("cdn.example", "192.0.2.50"));

                return Task.FromResult<DnsDatagram>(null);
            });

            Assert.Equal(DnsResponseCode.NoError, result.RCODE);
            Assert.Equal(2, result.Answer.Count);
            Assert.Equal(DnsResourceRecordType.CNAME, result.Answer[0].Type);
            Assert.Equal(DnsResourceRecordType.A, result.Answer[1].Type);
        }

        static DnsDatagram CnameOnly(string owner, string target)
        {
            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(owner, DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord(owner, DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData(target))]);
        }

        static DnsDatagram Address(string owner, string ip)
        {
            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(owner, DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(ip)))]);
        }
    }
}
