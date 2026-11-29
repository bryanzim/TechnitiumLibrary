using System.Net.Http;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DaneDnssecClientTests
    {
        [Fact]
        public void DaneRequiresDnssecValidatingClient()
        {
            DnsClient client = new DnsClient();
            client.DnssecValidation = false;
            Assert.Throws<HttpRequestException>(() => HttpClientNetworkHandler.EnsureDaneUsesDnssecValidatingClient(client));

            client.DnssecValidation = true;
            HttpClientNetworkHandler.EnsureDaneUsesDnssecValidatingClient(client);
        }

        [Fact]
        public void NonSecureTlsaAnswersAreDetected()
        {
            DnsTLSARecordData tlsa = new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.SPKI, DnsTLSAMatchingType.SHA2_256, new byte[32]);
            DnsResourceRecord record = new DnsResourceRecord("_443._tcp.example.com", DnsResourceRecordType.TLSA, DnsClass.IN, 60, tlsa);
            record.SetDnssecStatus(DnssecStatus.Insecure, force: true);

            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                new[] { new DnsQuestionRecord("_443._tcp.example.com", DnsResourceRecordType.TLSA, DnsClass.IN) },
                new[] { record });

            Assert.True(DnsClient.HasNonSecureTlsaAnswer(response));
            Assert.Empty(DnsClient.ParseResponseTLSA(response)!);
        }
    }
}
