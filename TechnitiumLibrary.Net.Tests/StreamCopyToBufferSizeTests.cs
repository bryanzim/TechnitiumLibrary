using System;
using System.IO;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class StreamCopyToBufferSizeTests
    {
        [Fact]
        public void ZeroBufferSizeThrowsBeforeReading()
        {
            using MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3 });
            using MemoryStream destination = new MemoryStream();

            Assert.Throws<ArgumentOutOfRangeException>(() => source.CopyTo(destination, 0, 3));
            Assert.Equal(0, source.Position);
            Assert.Equal(0, destination.Length);
        }

        [Fact]
        public async Task ZeroBufferSizeAsyncThrowsBeforeReading()
        {
            using MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3 });
            using MemoryStream destination = new MemoryStream();

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => source.CopyToAsync(destination, 0, 3));
            Assert.Equal(0, source.Position);
            Assert.Equal(0, destination.Length);
        }
    }
}
