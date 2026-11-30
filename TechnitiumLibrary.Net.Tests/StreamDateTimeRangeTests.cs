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

        [Fact]
        public async Task DateTimeMaxValueRoundTripsWithoutAnInvalidDataException()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteDateTime(DateTime.MaxValue);
                stream.Position = 0;
                Assert.Equal(DateTime.UnixEpoch.AddMilliseconds(253402300799999L), stream.ReadDateTime());
            }

            using (MemoryStream stream = new MemoryStream())
            {
                await stream.WriteDateTimeAsync(DateTime.MaxValue);
                stream.Position = 0;
                Assert.Equal(DateTime.UnixEpoch.AddMilliseconds(253402300799999L), await stream.ReadDateTimeAsync());
            }
        }

        [Fact]
        public async Task DateTimeMinValueRoundTrips()
        {
            DateTime min = new DateTime(DateTime.MinValue.Ticks, DateTimeKind.Utc);

            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteDateTime(min);
                stream.Position = 0;
                Assert.Equal(min, stream.ReadDateTime());
            }

            using (MemoryStream stream = new MemoryStream())
            {
                await stream.WriteDateTimeAsync(min);
                stream.Position = 0;
                Assert.Equal(min, await stream.ReadDateTimeAsync());
            }
        }

        [Fact]
        public void WrittenValueIsClampedToTheReadableRange()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteDateTime(new DateTime(DateTime.MaxValue.Ticks, DateTimeKind.Utc));
                Assert.Equal(253402300799999L, BinaryPrimitives.ReadInt64LittleEndian(stream.ToArray()));
            }

            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteDateTime(new DateTime(DateTime.MinValue.Ticks, DateTimeKind.Utc));
                Assert.Equal(-62135596800000L, BinaryPrimitives.ReadInt64LittleEndian(stream.ToArray()));
            }
        }

        [Fact]
        public void OrdinaryDateTimeKeepsMillisecondPrecision()
        {
            DateTime value = new DateTime(2026, 11, 29, 12, 34, 56, 789, DateTimeKind.Utc);

            using (MemoryStream stream = new MemoryStream())
            {
                stream.WriteDateTime(value);
                stream.Position = 0;
                Assert.Equal(value, stream.ReadDateTime());
            }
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
