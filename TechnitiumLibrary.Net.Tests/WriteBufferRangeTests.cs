using System;
using System.IO;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class WriteBufferRangeTests
    {
        [Theory]
        [InlineData(-1, 1)]
        [InlineData(0, -1)]
        [InlineData(0, 5)]
        [InlineData(4, 2)]
        [InlineData(int.MaxValue, 2)]
        public void InvalidRangeThrowsWithoutWritingALengthPrefix(int offset, int count)
        {
            using (MemoryStream ms = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(ms))
            {
                Assert.ThrowsAny<ArgumentException>(() => writer.WriteBuffer(new byte[4], offset, count));
                writer.Flush();
                Assert.Equal(0, ms.Length);
            }
        }

        [Fact]
        public void NullBufferThrowsWithoutWritingALengthPrefix()
        {
            using (MemoryStream ms = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(ms))
            {
                Assert.Throws<ArgumentNullException>(() => writer.WriteBuffer(null!, 0, 0));
                writer.Flush();
                Assert.Equal(0, ms.Length);
            }
        }

        [Fact]
        public void NullBufferOneArgumentThrowsWithoutWritingALengthPrefix()
        {
            using (MemoryStream ms = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(ms))
            {
                Assert.Throws<ArgumentNullException>(() => writer.WriteBuffer(null!));
                writer.Flush();
                Assert.Equal(0, ms.Length);
            }
        }

        [Fact]
        public void ValidRangeWritesLengthAndSlice()
        {
            using (MemoryStream ms = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(ms))
            {
                writer.WriteBuffer(new byte[] { 1, 2, 3, 4 }, 1, 2);
                writer.Flush();
                Assert.Equal(new byte[] { 2, 2, 3 }, ms.ToArray());
            }
        }
    }
}
