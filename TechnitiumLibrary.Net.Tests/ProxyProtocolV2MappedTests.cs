using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolV2MappedTests
    {
        static byte[] Ipv6Header(byte command, IPAddress source, IPAddress destination)
        {
            byte[] header = new byte[16 + 36];
            System.Text.Encoding.ASCII.GetBytes("\r\n\r\n\0\r\nQUIT\n").CopyTo(header, 0);
            header[12] = (byte)(0x20 | command); // version 2
            header[13] = 0x21; // AF_INET6 stream
            header[14] = 0;
            header[15] = 36;
            source.GetAddressBytes().CopyTo(header, 16);
            destination.GetAddressBytes().CopyTo(header, 32);
            header[48] = 0xDC;
            header[49] = 0x04;
            header[50] = 0x01;
            header[51] = 0xBB;
            return header;
        }

        static Task<ProxyProtocolStream> ParseAsync(byte[] header)
        {
            return ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header));
        }

        [Fact]
        public async Task Version2RejectsAnIpv4MappedSource()
        {
            byte[] header = Ipv6Header(1, IPAddress.Parse("::ffff:127.0.0.1"), IPAddress.Parse("2001:db8::2"));

            await Assert.ThrowsAsync<InvalidDataException>(() => ParseAsync(header));
        }

        [Fact]
        public async Task Version2RejectsAnIpv4MappedDestination()
        {
            byte[] header = Ipv6Header(1, IPAddress.Parse("2001:db8::1"), IPAddress.Parse("::ffff:10.0.0.1"));

            await Assert.ThrowsAsync<InvalidDataException>(() => ParseAsync(header));
        }

        [Fact]
        public async Task Version2StillAcceptsNativeIpv6Addresses()
        {
            ProxyProtocolStream proxy = await ParseAsync(Ipv6Header(1, IPAddress.Parse("2001:db8::1"), IPAddress.Parse("2001:db8::2")));

            Assert.Equal(IPAddress.Parse("2001:db8::1"), proxy.SourceAddress);
            Assert.Equal(IPAddress.Parse("2001:db8::2"), proxy.DestinationAddress);
            Assert.Equal((ushort)0xDC04, proxy.SourcePort);
            Assert.Equal((ushort)443, proxy.DestinationPort);
        }

        [Fact]
        public async Task Version2LocalDoesNotInspectTheAddressBlock()
        {
            ProxyProtocolStream proxy = await ParseAsync(Ipv6Header(0, IPAddress.Parse("::ffff:127.0.0.1"), IPAddress.Parse("::ffff:10.0.0.1")));

            Assert.True(proxy.IsLocal);
            Assert.Null(proxy.SourceAddress);
        }
    }
}
