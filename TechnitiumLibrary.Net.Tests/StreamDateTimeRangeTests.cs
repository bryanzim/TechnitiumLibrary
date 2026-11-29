using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class StreamDateTimeRangeTests
    {
        static MemoryStream Encode(long value)
        {
            byte[] bytes = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
            return new MemoryStream(bytes);
        }

        [Theory]
        [InlineData(long.MaxValue)]
        [InlineData(long.MinValue)]
        [InlineData(253402300800000L)]
        [InlineData(-62135596800001L)]
        public async Task OutOfRangeValueIsInvalidData(long value)
        {
            Assert.Throws<InvalidDataException>(() => Encode(value).ReadDateTime());
            await Assert.ThrowsAsync<InvalidDataException>(() => Encode(value).ReadDateTimeAsync());
        }

        [Theory]
        [InlineData(0L)]
        [InlineData(1700000000000L)]
        [InlineData(253402300799999L)]
        [InlineData(-62135596800000L)]
        public async Task BoundaryValuesAreAccepted(long value)
        {
            DateTime expected = DateTime.UnixEpoch.AddMilliseconds(value);

            Assert.Equal(expected, Encode(value).ReadDateTime());
            Assert.Equal(expected, await Encode(value).ReadDateTimeAsync());
        }
    }
}
