using System;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolParseTests
    {
        [Fact]
        public async Task Version1ParsesTcp4()
        {
            byte[] header = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n");
            using (MemoryStream stream = new MemoryStream(header))
            {
                ProxyProtocolStream proxy = await ProxyProtocolStream.CreateAsServerAsync(stream);
                Assert.Equal(IPAddress.Parse("192.0.2.1"), proxy.SourceAddress);
                Assert.Equal((ushort)56324, proxy.SourcePort);
            }
        }

        [Fact]
        public async Task Version1RejectsBadPortsAndFamilyMismatch()
        {
            byte[] badPort = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 xyz 443\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(badPort)));

            byte[] familyMismatch = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 2001:db8::1 198.51.100.2 1 443\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(familyMismatch)));
        }

        [Theory]
        [InlineData("+80")]
        [InlineData("-1")]
        [InlineData("0x50")]
        [InlineData("65536")]
        [InlineData("1_0")]
        public async Task Version1RejectsSignedAndMalformedPorts(string port)
        {
            byte[] header = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 " + port + " 443\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header)));

            header = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 56324 " + port + "\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header)));
        }

        [Fact]
        public async Task Version2RejectsShortIpv4AddressBlocks()
        {
            byte[] header = new byte[20];
            // \r\n\r\n\0\r\nQUIT\n
            System.Text.Encoding.ASCII.GetBytes("\r\n\r\n\0\r\nQUIT\n").CopyTo(header, 0);
            header[12] = 0x21; // version 2, PROXY
            header[13] = 0x11; // AF_INET stream
            header[14] = 0;
            header[15] = 4; // too short for IPv4 block

            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header)));
        }

        [Fact]
        public void HeaderBufferAllowsCommonTlvs()
        {
            Assert.Equal(2048, ProxyProtocolStream.MaxHeaderBufferLength);
        }

        [Fact]
        public async Task Version1RejectsLinesWithoutCrlfPast107Bytes()
        {
            byte[] header = System.Text.Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443 " + new string('A', 80));
            Assert.True(header.Length >= 107);
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header)));
        }
    }
}
