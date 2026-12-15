using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Http;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc9110HttpTests
    {
        [Fact]
        public async Task ContentLengthRejectsALeadingSign()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc");

            await Assert.ThrowsAsync<HttpRequestException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(request)));
        }

        [Fact]
        public async Task TransferEncodingWithContentLengthIsRejected()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n");
            await Assert.ThrowsAsync<HttpRequestException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(request)));

            byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n");
            await Assert.ThrowsAsync<HttpRequestException>(() => HttpResponse.ReadResponseAsync(new MemoryStream(response)));
        }

        [Fact]
        public async Task ResponseStatusCodeMustBeAnInteger()
        {
            byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 OK Broken\r\n\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => HttpResponse.ReadResponseAsync(new MemoryStream(response)));
        }

        [Theory]
        [InlineData("+200")]
        [InlineData("0200")]
        [InlineData("0599")]
        [InlineData("2")]
        [InlineData("20")]
        [InlineData("2000")]
        public async Task ResponseStatusCodeMustBeExactlyThreeDigits(string statusCode)
        {
            // Status-code is the second space-separated token; trailing spaces cannot appear inside that token.
            byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 " + statusCode + " OK\r\n\r\n");
            await Assert.ThrowsAsync<InvalidDataException>(() => HttpResponse.ReadResponseAsync(new MemoryStream(response)));
        }

        [Fact]
        public async Task ContentLengthReadsTheDigitCount()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcEXTRA");
            HttpRequest httpRequest = await HttpRequest.ReadRequestAsync(new MemoryStream(request));
            byte[] body = new byte[3];

            Assert.Equal(3, httpRequest.InputStream.Read(body, 0, 3));
            Assert.Equal("abc", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public async Task ResponseWithoutALengthReadsUntilTheConnectionCloses()
        {
            byte[] responseBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello");
            HttpResponse response = await HttpResponse.ReadResponseAsync(new MemoryStream(responseBytes));

            using (MemoryStream body = new MemoryStream())
            {
                response.OutputStream.CopyTo(body);
                Assert.Equal("hello", Encoding.ASCII.GetString(body.ToArray()));
            }
        }

        [Fact]
        public async Task NoContentResponseHasNoBody()
        {
            byte[] responseBytes = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\n\r\n");
            HttpResponse response = await HttpResponse.ReadResponseAsync(new MemoryStream(responseBytes));

            Assert.Null(response.OutputStream);
        }

        [Fact]
        public async Task NoContentWithContentLengthLeavesTheFollowingResponse()
        {
            await AssertFollowingResponseIsLeftIntactAsync("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", 204);
        }

        [Fact]
        public async Task NotModifiedWithContentLengthLeavesTheFollowingResponse()
        {
            await AssertFollowingResponseIsLeftIntactAsync("HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", 304);
        }

        [Fact]
        public async Task ContinueResponseHasNoBody()
        {
            await AssertFollowingResponseIsLeftIntactAsync("HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n", 100);
        }

        static async Task AssertFollowingResponseIsLeftIntactAsync(string head, int statusCode)
        {
            byte[] responseBytes = Encoding.ASCII.GetBytes(head + "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nping");
            MemoryStream stream = new MemoryStream(responseBytes);

            HttpResponse response = await HttpResponse.ReadResponseAsync(stream);
            Assert.Equal(statusCode, response.StatusCode);
            Assert.Null(response.OutputStream);

            HttpResponse next = await HttpResponse.ReadResponseAsync(stream);
            Assert.Equal("HTTP/1.1", next.Protocol);
            Assert.Equal(200, next.StatusCode);

            using (MemoryStream body = new MemoryStream())
            {
                next.OutputStream.CopyTo(body);
                Assert.Equal("ping", Encoding.ASCII.GetString(body.ToArray()));
            }
        }
    }
}
