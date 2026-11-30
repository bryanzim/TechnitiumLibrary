using System.IO;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3ParseTests
    {
        [Fact]
        public void StatRequiresTwoNonNegativeIntegers()
        {
            Assert.True(Pop3Client.TryParseStatResponse("+OK 2 320", out int messages, out long size));
            Assert.Equal(2, messages);
            Assert.Equal(320, size);

            Assert.False(Pop3Client.TryParseStatResponse("+OK", out _, out _));
            Assert.False(Pop3Client.TryParseStatResponse("+OK 2", out _, out _));
            Assert.False(Pop3Client.TryParseStatResponse("+OK -1 10", out _, out _));
        }

        [Fact]
        public void ListEntriesRequireMessageNumberAndSize()
        {
            Assert.True(Pop3Client.TryParseListEntry("1 120", out int number, out long size));
            Assert.Equal(1, number);
            Assert.Equal(120, size);

            Assert.False(Pop3Client.TryParseListEntry("1", out _, out _));
            Assert.False(Pop3Client.TryParseListEntry("0 10", out _, out _));

            using (StringReader reader = new StringReader("1\r\n.\r\n"))
            {
                Assert.Throws<Pop3Exception>(() => Pop3Client.ReadPop3List(reader, 10));
            }
        }

        [Fact]
        public void ApopTimestampsMustLookLikeRfc1939MsgIds()
        {
            Assert.Equal("<abc@example>", Pop3Client.ExtractApopTimestamp("+OK Hello <abc@example>"));
            Assert.Null(Pop3Client.ExtractApopTimestamp("+OK Hello <no-at-sign>"));
            Assert.Null(Pop3Client.ExtractApopTimestamp("+OK Hello <a b@example>"));
            Assert.False(Pop3Client.IsValidApopTimestamp("<noatsign>"));
            Assert.True(Pop3Client.IsValidApopTimestamp("<user@host>"));
        }
    }
}
