using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DaneUnusableTlsaTests
    {
        private sealed class FakeDnsClient : IDnsClient
        {
            private readonly DnsResourceRecord[] _tlsaAnswers;

            public FakeDnsClient(params DnsResourceRecord[] tlsaAnswers)
            {
                _tlsaAnswers = tlsaAnswers;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord[] answers;

                if (question.Type == DnsResourceRecordType.A)
                {
                    DnsResourceRecord a = new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("203.0.113.10")));
                    a.SetDnssecStatus(DnssecStatus.Secure, true);
                    answers = new[] { a };
                }
                else
                {
                    answers = _tlsaAnswers;
                }

                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new[] { question }, answers));
            }
        }

        private static DnsResourceRecord Tlsa(DnsTLSACertificateUsage usage, DnsTLSASelector selector, DnsTLSAMatchingType matching, byte[] data, DnssecStatus status = DnssecStatus.Secure)
        {
            DnsResourceRecord record = new DnsResourceRecord("_443._tcp.example.com", DnsResourceRecordType.TLSA, DnsClass.IN, 300, new DnsTLSARecordData(usage, selector, matching, data));
            record.SetDnssecStatus(status, true);
            return record;
        }

        private static DnsDatagram TlsaResponse(params DnsResourceRecord[] answers)
        {
            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError,
                new[] { new DnsQuestionRecord("_443._tcp.example.com", DnsResourceRecordType.TLSA, DnsClass.IN) }, answers);
        }

        private static HttpClientNetworkHandler CreateHandler(params DnsResourceRecord[] tlsaAnswers)
        {
            HttpClientNetworkHandler handler = new HttpClientNetworkHandler();
            handler.NetworkType = HttpClientNetworkType.IPv4Only;
            handler.DnsClient = new FakeDnsClient(tlsaAnswers);
            handler.EnableDANE = true;
            return handler;
        }

        [Fact]
        public void SecureTlsaWithOnlyUnusableRecordsIsDetected()
        {
            DnsResourceRecord badUsage = Tlsa((DnsTLSACertificateUsage)9, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, new byte[] { 1 });
            DnsDatagram response = TlsaResponse(badUsage);

            Assert.Empty(DnsClient.ParseResponseTLSA(response));
            Assert.True(HttpClientNetworkHandler.HasUnusableSecureTlsaRecords(response));
        }

        [Fact]
        public void AnEmptyAnswerIsNotAnUnusableRrset()
        {
            Assert.False(HttpClientNetworkHandler.HasUnusableSecureTlsaRecords(TlsaResponse()));
            Assert.False(HttpClientNetworkHandler.HasUnusableSecureTlsaRecords(null));
        }

        [Fact]
        public async Task UnusableSecureTlsaFailsClosedInsteadOfFallingBackToPkix()
        {
            HttpClientNetworkHandler handler = CreateHandler(
                Tlsa((DnsTLSACertificateUsage)9, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, new byte[] { 1 }), //unknown usage
                Tlsa(DnsTLSACertificateUsage.DANE_EE, (DnsTLSASelector)7, DnsTLSAMatchingType.SHA2_256, new byte[32])); //unknown selector

            HttpRequestException ex = await Assert.ThrowsAsync<HttpRequestException>(async () => await handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None));
            Assert.Contains("unusable", ex.Message);
        }

        [Fact]
        public async Task UsableSecureTlsaStillResolves()
        {
            HttpClientNetworkHandler handler = CreateHandler(
                Tlsa(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.SPKI, DnsTLSAMatchingType.SHA2_256, new byte[32]),
                Tlsa((DnsTLSACertificateUsage)9, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, new byte[] { 1 })); //an unusable sibling does not matter

            var result = await handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None);

            Assert.Single(result.TlsaRecords);
        }

        [Fact]
        public async Task NoTlsaRecordsStillFallsBackToPkix()
        {
            HttpClientNetworkHandler handler = CreateHandler();

            var result = await handler.ResolveAddressesAsync("example.com", 443, CancellationToken.None);

            Assert.Null(result.TlsaRecords);
        }
    }
}
