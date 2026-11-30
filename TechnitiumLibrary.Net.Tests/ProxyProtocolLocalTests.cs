using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolLocalTests
    {
        [Fact]
        public async Task Version2LocalIgnoresAddresses()
        {
            byte[] header = new byte[28];
            System.Text.Encoding.ASCII.GetBytes("\r\n\r\n\0\r\nQUIT\n").CopyTo(header, 0);
            header[12] = 0x20; // version 2, LOCAL
            header[13] = 0x11; // AF_INET stream
            header[14] = 0;
            header[15] = 12;
            header[16] = 192;
            header[17] = 0;
            header[18] = 2;
            header[19] = 1;
            header[20] = 198;
            header[21] = 51;
            header[22] = 100;
            header[23] = 2;
            header[24] = 0xDC;
            header[25] = 0x04;
            header[26] = 0x01;
            header[27] = 0xBB;

            using (MemoryStream stream = new MemoryStream(header))
            {
                ProxyProtocolStream proxy = await ProxyProtocolStream.CreateAsServerAsync(stream);
                Assert.True(proxy.IsLocal);
                Assert.Null(proxy.SourceAddress);
                Assert.Null(proxy.DestinationAddress);
                Assert.Equal((ushort)0, proxy.SourcePort);
            }
        }

        [Fact]
        public void StrictIpv4RejectsShortForms()
        {
            Assert.False(ProxyProtocolStream.TryParseProxyV1Address("127.1", AddressFamily.InterNetwork, out _));
            Assert.False(ProxyProtocolStream.TryParseProxyV1Address("0x7f.0.0.1", AddressFamily.InterNetwork, out _));
            Assert.True(ProxyProtocolStream.TryParseProxyV1Address("192.0.2.1", AddressFamily.InterNetwork, out IPAddress address));
            Assert.Equal(IPAddress.Parse("192.0.2.1"), address);
        }

        [Fact]
        public async Task Version1RejectsMissingSpaceAfterProxy()
        {
            byte[] header = System.Text.Encoding.ASCII.GetBytes("PROXYFOO TCP4 192.0.2.1 198.51.100.2 1 443\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header)));
        }
    }
}
