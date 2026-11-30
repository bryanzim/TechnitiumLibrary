using System;
using System.IO;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.ProxyProtocol;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyProtocolHeaderDeadlineTests
    {
        [Fact]
        public async Task AHeaderThatNeverCompletesTimesOut()
        {
            Pipe pipe = new Pipe();
            using (Stream reader = pipe.Reader.AsStream())
            {
                //a partial header, then silence
                await pipe.Writer.WriteAsync(Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.1"));

                await Assert.ThrowsAsync<TimeoutException>(() => ProxyProtocolStream.CreateAsServerAsync(reader, TimeSpan.FromMilliseconds(300)));
            }
        }

        [Fact]
        public async Task ACallerCancellationIsNotReportedAsATimeout()
        {
            Pipe pipe = new Pipe();
            using (Stream reader = pipe.Reader.AsStream())
            using (CancellationTokenSource cts = new CancellationTokenSource(100))
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ProxyProtocolStream.CreateAsServerAsync(reader, TimeSpan.FromSeconds(30), cts.Token));
            }
        }

        [Fact]
        public async Task ACompleteHeaderWithinTheDeadlineParses()
        {
            byte[] header = Encoding.ASCII.GetBytes("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\npayload");

            ProxyProtocolStream proxy = await ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header), TimeSpan.FromSeconds(5));

            Assert.Equal(IPAddress.Parse("192.0.2.1"), proxy.SourceAddress);
            Assert.Equal((ushort)443, proxy.DestinationPort);

            byte[] buffer = new byte[16];
            int read = await proxy.ReadAsync(buffer, 0, buffer.Length, CancellationToken.None);
            Assert.Equal("payload", Encoding.ASCII.GetString(buffer, 0, read));
        }

        [Fact]
        public async Task ANonPositiveDeadlineIsRejected()
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(), TimeSpan.Zero));
        }

        [Fact]
        public async Task AMalformedHeaderStillReportsInvalidDataBeforeTheDeadline()
        {
            byte[] header = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n");

            await Assert.ThrowsAsync<InvalidDataException>(() => ProxyProtocolStream.CreateAsServerAsync(new MemoryStream(header), TimeSpan.FromSeconds(5)));
        }
    }
}
