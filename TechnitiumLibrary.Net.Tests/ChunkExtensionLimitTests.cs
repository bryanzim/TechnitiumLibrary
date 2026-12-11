using System.IO;
using System.Net.Http;
using System.Text;
using TechnitiumLibrary.Net.Http;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ChunkExtensionLimitTests
    {
        [Fact]
        public void AnOversizedChunkExtensionIsRejected()
        {
            byte[] hex = new byte[16];
            int hexLength = 0;
            bool extension = false;
            bool sizeEnded = false;
            bool carriageReturn = false;
            int extensionLength = 0;

            Assert.False(HttpChunkedStream.AcceptChunkSizeByte((byte)'1', hex, ref hexLength, ref extension, ref sizeEnded, ref carriageReturn, ref extensionLength));
            Assert.False(HttpChunkedStream.AcceptChunkSizeByte((byte)';', hex, ref hexLength, ref extension, ref sizeEnded, ref carriageReturn, ref extensionLength));

            HttpRequestException error = null;
            for (int i = 0; i < (5 * 1024); i++)
            {
                try
                {
                    HttpChunkedStream.AcceptChunkSizeByte((byte)'a', hex, ref hexLength, ref extension, ref sizeEnded, ref carriageReturn, ref extensionLength);
                }
                catch (HttpRequestException ex)
                {
                    error = ex;
                    break;
                }
            }

            Assert.NotNull(error);
            Assert.Contains("extension", error.Message);
        }

        [Fact]
        public void OversizedTrailersAreRejected()
        {
            string body = "0\r\nX-Pad: " + new string('a', 70 * 1024) + "\r\n\r\n";
            byte[] payload = Encoding.ASCII.GetBytes(body);
            HttpContentStream content = new HttpContentStream(new MemoryStream(payload), new byte[64], 0, 0);
            HttpChunkedStream chunked = new HttpChunkedStream(content);

            Assert.Throws<HttpRequestException>(() => chunked.Read(new byte[1], 0, 1));
        }
    }
}
