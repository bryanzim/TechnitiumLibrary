using System.IO;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class StreamExtensionsTests
    {
        [Fact]
        public void WriteShortStringRejectsCharactersTheEncodingCannotRepresent()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                Assert.Throws<EncoderFallbackException>(() => stream.WriteShortString("päss", Encoding.ASCII));
                Assert.Equal(0, stream.Length);
            }
        }

        [Fact]
        public async Task WriteShortStringAsyncRejectsCharactersTheEncodingCannotRepresent()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                await Assert.ThrowsAsync<EncoderFallbackException>(() => stream.WriteShortStringAsync("päss", Encoding.ASCII));
                Assert.Equal(0, stream.Length);
            }
        }

        [Fact]
        public void ReadShortStringRejectsBytesTheEncodingCannotRepresent()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 1, 0xE4 }))
                Assert.Throws<DecoderFallbackException>(() => stream.ReadShortString(Encoding.ASCII));
        }

        [Fact]
        public async Task ReadShortStringAsyncRejectsBytesTheEncodingCannotRepresent()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 1, 0xE4 }))
                await Assert.ThrowsAsync<DecoderFallbackException>(() => stream.ReadShortStringAsync(Encoding.ASCII));
        }

        [Fact]
        public void WriteShortStringRoundTripsCharactersTheEncodingCanRepresent()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteShortString("päss", Encoding.UTF8);
                stream.Position = 0;
                Assert.Equal("päss", stream.ReadShortString(Encoding.UTF8));
            }

            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteShortString("pass", Encoding.ASCII);
                stream.Position = 0;
                Assert.Equal("pass", stream.ReadShortString(Encoding.ASCII));
            }
        }

        [Fact]
        public void ReadShortStringKeepsOctetsThatLatin1CanRepresent()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 1, 0xE4 }))
                Assert.Equal("ä", stream.ReadShortString(Encoding.Latin1));
        }
    }
}
