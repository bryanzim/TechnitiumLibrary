using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolBufferBoundaryTests
    {
        static byte[] BuildV2Ipv4(int addressLength)
        {
            byte[] header = new byte[16 + addressLength];
            Encoding.ASCII.GetBytes("\r\n\r\n\0\r\nQUIT\n").CopyTo(header, 0);
            header[12] = 0x21; // version 2, PROXY
            header[13] = 0x11; // AF_INET, stream
            header[14] = (byte)(addressLength >> 8);
            header[15] = (byte)addressLength;
            header[16] = 192; header[17] = 0; header[18] = 2; header[19] = 1;
            header[20] = 198; header[21] = 51; header[22] = 100; header[23] = 2;
            header[24] = 0x01; header[25] = 0xBB; // source port 443
            header[26] = 0x00; header[27] = 0x50; // destination port 80
            return header;
        }

        [Fact]
        public async Task AV2HeaderThatExactlyFillsTheBufferIsParsedAfterTheFinalRead()
        {
            int addressLength = ProxyProtocolStream.MaxHeaderBufferLength - 16;
            byte[] header = BuildV2Ipv4(addressLength);
            Assert.Equal(ProxyProtocolStream.MaxHeaderBufferLength, header.Length);

            // the first read returns only the fixed part, so the second read is the one that fills the buffer
            using (SplitStream split = new SplitStream(header, 16))
            {
                ProxyProtocolStream proxy = await ProxyProtocolStream.CreateAsServerAsync(split);

                Assert.Equal(IPAddress.Parse("192.0.2.1"), proxy.SourceAddress);
                Assert.Equal((ushort)443, proxy.SourcePort);
                Assert.Equal((ushort)80, proxy.DestinationPort);
            }
        }

        // First read returns firstChunk bytes, the next read returns everything that remains.
        sealed class SplitStream : MemoryStream
        {
            readonly int _first;
            bool _firstDone;

            public SplitStream(byte[] data, int first) : base(data)
            {
                _first = first;
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (!_firstDone)
                {
                    _firstDone = true;
                    return base.ReadAsync(buffer.Slice(0, Math.Min(buffer.Length, _first)), cancellationToken);
                }

                return base.ReadAsync(buffer, cancellationToken);
            }
        }

        [Fact]
        public async Task AV2HeaderOneByteOverTheBufferIsRejected()
        {
            byte[] header = BuildV2Ipv4(ProxyProtocolStream.MaxHeaderBufferLength - 16 + 1);

            using (SplitStream split = new SplitStream(header, 16))
            {
                await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(split));
            }
        }

        [Fact]
        public async Task AV2HeaderThatEndsOneByteBeforeTheBufferLimitStillParses()
        {
            byte[] header = BuildV2Ipv4(ProxyProtocolStream.MaxHeaderBufferLength - 16 - 1);

            using (SplitStream split = new SplitStream(header, 16))
            {
                ProxyProtocolStream proxy = await ProxyProtocolStream.CreateAsServerAsync(split);
                Assert.Equal((ushort)443, proxy.SourcePort);
            }
        }
    }
}
