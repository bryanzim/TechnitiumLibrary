using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // UDP TC → TCP fallback decision and UDP oversize/fragmentation spoof seam.
    public sealed class DnsClientUdpTcpFallbackTests
    {
        [Fact]
        public void TruncatedUdpResponseTriggersTcpFallback()
        {
            DnsDatagram truncated = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, true, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            Assert.True(truncated.Truncation);
            Assert.True(DnsClient.ShouldFallbackToTcpForTruncation(truncated, DnsTransportProtocol.Udp));
            Assert.False(DnsClient.ShouldFallbackToTcpForTruncation(truncated, DnsTransportProtocol.Tcp));
        }

        [Fact]
        public void NonTruncatedUdpResponseDoesNotTriggerTcpFallback()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            Assert.False(DnsClient.ShouldFallbackToTcpForTruncation(response, DnsTransportProtocol.Udp));
        }

        [Fact]
        public void UdpReceiveLargerThanPayloadIsTreatedAsSpoofed()
        {
            Assert.Throws<DnsClientResponseSpoofedException>(() => UdpClientConnection.ThrowIfUdpReceiveOversize(513, 512));
            UdpClientConnection.ThrowIfUdpReceiveOversize(512, 512);
            UdpClientConnection.ThrowIfUdpReceiveOversize(1232, 1232);
        }
    }
}
