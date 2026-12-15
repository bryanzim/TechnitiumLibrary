using System;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 9250: DNS over Dedicated QUIC Connections (DoQ).
    // Live Quic is not required — ALPN, error codes, protocol gating, and length-prefix framing
    // (shared with TCP / WriteToTcpAsync) are covered as unit seams.
    public sealed class Rfc9250DoqTests
    {
        [Fact]
        public void DoqAlpnIsTheRfc9250Identifier()
        {
            Assert.Equal("doq", QuicClientConnection.DoqAlpn);
        }

        [Fact]
        public void DoqErrorCodesMatchRfc9250()
        {
            Assert.Equal(0, (long)DnsOverQuicErrorCodes.DOQ_NO_ERROR);
            Assert.Equal(1, (long)DnsOverQuicErrorCodes.DOQ_INTERNAL_ERROR);
            Assert.Equal(2, (long)DnsOverQuicErrorCodes.DOQ_PROTOCOL_ERROR);
            Assert.Equal(3, (long)DnsOverQuicErrorCodes.DOQ_REQUEST_CANCELLED);
            Assert.Equal(4, (long)DnsOverQuicErrorCodes.DOQ_EXCESSIVE_LOAD);
            Assert.Equal(5, (long)DnsOverQuicErrorCodes.DOQ_UNSPECIFIED_ERROR);
            Assert.Equal(0xd098ea5eL, (long)DnsOverQuicErrorCodes.DOQ_ERROR_RESERVED);
        }

        [Fact]
        public void QuicConnectionRejectsANonQuicNameServer()
        {
            NameServerAddress udp = new NameServerAddress(IPAddress.Parse("192.0.2.1"), DnsTransportProtocol.Udp);

            Assert.Throws<ArgumentException>(() => new QuicClientConnection(udp, null));
        }

        [Fact]
        public void QuicNameServerAddressParsesWithDoqPort()
        {
            NameServerAddress server = NameServerAddress.Parse("quic://dns.example:853");

            Assert.Equal(DnsTransportProtocol.Quic, server.Protocol);
            Assert.Equal(853, server.Port);
            using (QuicClientConnection connection = new QuicClientConnection(server, null))
                Assert.Equal(DnsTransportProtocol.Quic, connection.Server.Protocol);
        }

        [Fact]
        public async Task DoqLengthPrefixFramingRoundTripsViaSharedTcpHelpers()
        {
            // RFC 9250 §4.2: DoQ streams use the same 2-octet length prefix as DNS-over-TCP (RFC 7766).
            DnsDatagram request = new DnsDatagram(0x9250, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            using (MemoryStream stream = new MemoryStream())
            {
                await request.WriteToTcpAsync(stream);
                stream.Position = 0;

                Assert.Equal(2 + request.GetUncompressedSize(), stream.Length);

                DnsDatagram read = await DnsDatagram.ReadFromTcpAsync(stream);
                Assert.Equal(request.Identifier, read.Identifier);
                Assert.Equal("example.com", read.Question[0].Name);
            }
        }
    }
}
