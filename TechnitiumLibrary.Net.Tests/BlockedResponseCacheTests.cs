using System.Threading.Tasks;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // Blocked / sinkhole detection feeds DnsCache BlockedCache (RFC 8914 EDE codes + 0.0.0.0 / ::).
    public sealed class BlockedResponseCacheTests
    {
        [Theory]
        [InlineData(EDnsExtendedDnsErrorCode.Blocked)]
        [InlineData(EDnsExtendedDnsErrorCode.Censored)]
        [InlineData(EDnsExtendedDnsErrorCode.Filtered)]
        [InlineData(EDnsExtendedDnsErrorCode.Prohibited)]
        public void IsBlockedResponseDetectsEdeBlockCodes(EDnsExtendedDnsErrorCode code)
        {
            DnsDatagram response = RecursiveNoError(DnsResourceRecordType.A, null,
                [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(code, "policy"))]);

            Assert.True(response.IsBlockedResponse());
        }

        [Fact]
        public void IsBlockedResponseDetectsIpv4Sinkhole()
        {
            DnsDatagram response = RecursiveNoError(DnsResourceRecordType.A,
                [new DnsResourceRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Any))]);

            Assert.True(response.IsBlockedResponse());
        }

        [Fact]
        public void IsBlockedResponseDetectsIpv6Sinkhole()
        {
            DnsDatagram response = RecursiveNoError(DnsResourceRecordType.AAAA,
                [new DnsResourceRecord("blocked.example", DnsResourceRecordType.AAAA, DnsClass.IN, 60, new DnsAAAARecordData(IPAddress.IPv6Any))]);

            Assert.True(response.IsBlockedResponse());
        }

        [Fact]
        public void AuthoritativeOrNonRecursiveResponsesAreNotTreatedAsBlocked()
        {
            DnsDatagram authoritative = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Any))]);

            DnsDatagram nonRecursive = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN)],
                [new DnsResourceRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Any))]);

            Assert.False(authoritative.IsBlockedResponse());
            Assert.False(nonRecursive.IsBlockedResponse());
        }

        [Fact]
        public void NormalAddressAnswerIsNotBlocked()
        {
            DnsDatagram response = RecursiveNoError(DnsResourceRecordType.A,
                [new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1")))]);

            Assert.False(response.IsBlockedResponse());
        }

        [Fact]
        public async Task BlockedResponseIsCachedAsBlockedCacheAndServesTheSinkhole()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN);
            DnsDatagram upstream = RecursiveNoError(DnsResourceRecordType.A,
                [new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, 120, new DnsARecordData(IPAddress.Any))],
                [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Blocked, "policy"))]);
            upstream.SetMetadata(new NameServerAddress(IPAddress.Parse("192.0.2.53")));

            Assert.True(upstream.IsBlockedResponse());

            DnsCache cache = new DnsCache();
            cache.CacheResponse(upstream);

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);
            DnsDatagram cached = await cache.QueryAsync(request);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Single(cached.Answer);
            Assert.Equal(IPAddress.Any, ((DnsARecordData)cached.Answer[0].RDATA).Address);
        }

        static DnsDatagram RecursiveNoError(DnsResourceRecordType qtype, DnsResourceRecord[] answers, EDnsOption[] options = null)
        {
            return new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(answers is null || answers.Length == 0 ? "blocked.example" : answers[0].Name, qtype, DnsClass.IN)],
                answers,
                udpPayloadSize: options is null ? ushort.MinValue : (ushort)1232,
                options: options);
        }
    }
}
