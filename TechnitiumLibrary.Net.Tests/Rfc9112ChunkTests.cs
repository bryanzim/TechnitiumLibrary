using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Http;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc9112ChunkTests
    {
        [Fact]
        public void ChunkSizeEndsAtTheCarriageReturn()
        {
            byte[] body = ReadChunks("5\r\nhello\r\n0\r\n\r\n");

            Assert.Equal("hello", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public void ADigitAfterTheCarriageReturnIsRejected()
        {
            Assert.Throws<HttpRequestException>(() => ReadChunks("1\r2\nhello\r\n0\r\n\r\n"));
        }

        [Fact]
        public void ChunkLimitCountsTheDecodedBody()
        {
            byte[] body = ReadChunks("5\r\nhello\r\n0\r\n\r\n", 5);

            Assert.Equal("hello", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public void ChunkLimitRejectsABodyPastTheLimit()
        {
            Assert.Throws<HttpRequestException>(() => ReadChunks("6\r\nhello!\r\n0\r\n\r\n", 5));
        }

        [Fact]
        public void ALargeChunkIsNotBufferedBeforeTheFirstByte()
        {
            byte[] payload = new byte[20000];
            for (int i = 0; i < payload.Length; i++)
                payload[i] = (byte)'A';

            string wire = payload.Length.ToString("X") + "\r\n" + Encoding.ASCII.GetString(payload) + "\r\n0\r\n\r\n";
            CountingStream source = new CountingStream(Encoding.ASCII.GetBytes(wire));
            HttpContentStream content = new HttpContentStream(source, new byte[64], 0, 0);
            HttpChunkedStream chunked = new HttpChunkedStream(content);
            byte[] first = new byte[8];

            Assert.Equal(8, chunked.Read(first, 0, first.Length));
            Assert.True(source.TotalRead < 1024, "The chunk reader consumed " + source.TotalRead + " bytes before returning the first 8.");
            Assert.Equal("AAAAAAAA", Encoding.ASCII.GetString(first));
        }

        [Fact]
        public async Task ALargeChunkIsNotBufferedBeforeTheFirstAsyncByte()
        {
            byte[] payload = new byte[20000];
            for (int i = 0; i < payload.Length; i++)
                payload[i] = (byte)'B';

            string wire = payload.Length.ToString("X") + "\r\n" + Encoding.ASCII.GetString(payload) + "\r\n0\r\n\r\n";
            CountingStream source = new CountingStream(Encoding.ASCII.GetBytes(wire));
            HttpContentStream content = new HttpContentStream(source, new byte[64], 0, 0);
            HttpChunkedStream chunked = new HttpChunkedStream(content);
            byte[] first = new byte[8];

            Assert.Equal(8, await chunked.ReadAsync(first, 0, first.Length));
            Assert.True(source.TotalRead < 1024, "The chunk reader consumed " + source.TotalRead + " bytes before returning the first 8.");
            Assert.Equal("BBBBBBBB", Encoding.ASCII.GetString(first));
        }

        [Fact]
        public void ZeroLengthContentReadLeavesTheBodyUnread()
        {
            byte[] payload = Encoding.ASCII.GetBytes("hello");
            HttpContentStream content = new HttpContentStream(new MemoryStream(payload), new byte[64], 0, 0, 5);
            byte[] buffer = new byte[5];

            Assert.Equal(0, content.Read(buffer, 0, 0));
            Assert.Equal(5, content.Read(buffer, 0, 5));
            Assert.Equal("hello", Encoding.ASCII.GetString(buffer));
        }

        [Fact]
        public void ExtraCarriageReturnsDoNotEndTrailers()
        {
            // A CR-only line is not the trailer terminator, so the stream must continue.
            Assert.Throws<EndOfStreamException>(() => ReadChunks("0\r\n\r\r\n"));
            Assert.Empty(ReadChunks("0\r\n\r\r\n\r\n"));
        }

        [Fact]
        public void BareLineFeedDoesNotEndTrailers()
        {
            Assert.Throws<HttpRequestException>(() => ReadChunks("0\r\n\n"));
        }

        [Fact]
        public void BareLineFeedDoesNotEndAChunkSizeLine()
        {
            Assert.Throws<HttpRequestException>(() => ReadChunks("5\nhello\r\n0\r\n\r\n"));
        }

        [Fact]
        public void FreeformTextAfterChunkSizeWhitespaceIsRejected()
        {
            // RFC 9112: after chunk-size, only BWS then ';' starts chunk-ext — not bare text.
            Assert.Throws<HttpRequestException>(() => ReadChunks("5 foo\r\nhello\r\n0\r\n\r\n"));
            Assert.Throws<HttpRequestException>(() => ReadChunks("5\tfoo\r\nhello\r\n0\r\n\r\n"));
        }

        [Fact]
        public void BwsBeforeAChunkExtensionIsAccepted()
        {
            byte[] body = ReadChunks("5 ;ext=1\r\nhello\r\n0\r\n\r\n");
            Assert.Equal("hello", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public void TrailingBwsBeforeChunkSizeCrlfIsAccepted()
        {
            byte[] body = ReadChunks("5 \r\nhello\r\n0\r\n\r\n");
            Assert.Equal("hello", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public void TrailerFieldsStillRoundTripBeforeTheFinalCRLF()
        {
            byte[] body = ReadChunks("0\r\nFoo: bar\r\n\r\n");
            Assert.Empty(body);
        }

        sealed class CountingStream : MemoryStream
        {
            public int TotalRead;

            public CountingStream(byte[] buffer)
                : base(buffer)
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                int read = base.Read(buffer, offset, count);
                TotalRead += read;
                return read;
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                return Task.FromResult(Read(buffer, offset, count));
            }
        }

        static byte[] ReadChunks(string wire, int maxContentLength = -1)
        {
            byte[] payload = Encoding.ASCII.GetBytes(wire);
            HttpContentStream content = new HttpContentStream(new MemoryStream(payload), new byte[64], 0, 0);
            HttpChunkedStream chunked = new HttpChunkedStream(content, maxContentLength);
            using (MemoryStream body = new MemoryStream())
            {
                chunked.CopyTo(body);
                return body.ToArray();
            }
        }
    }
}
