using System.IO;
using System.Text;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3LineLimitTests
    {
        [Fact]
        public void ANormalLineIsReturnedWithoutTheTerminator()
        {
            using (StringReader reader = new StringReader("+OK ready\r\n"))
            {
                Assert.Equal("+OK ready", Pop3Client.ReadPop3Line(reader));
            }
        }

        [Fact]
        public void AnOversizedLineIsRejected()
        {
            string payload = new string('a', Pop3Client.MaxLineLength + 8) + "\r\n";

            using (StringReader reader = new StringReader(payload))
            {
                Assert.Throws<Pop3Exception>(() => Pop3Client.ReadPop3Line(reader));
            }
        }

        [Fact]
        public void LoneCarriageReturnsStillRespectTheLineCap()
        {
            // A stream of "\ra" pairs used to append '\r' without a length check and bypass MaxLineLength.
            StringBuilder payload = new StringBuilder(Pop3Client.MaxLineLength + 16);
            for (int i = 0; i < Pop3Client.MaxLineLength + 4; i++)
            {
                payload.Append('\r');
                payload.Append('a');
            }
            payload.Append("\r\n");

            using (StringReader reader = new StringReader(payload.ToString()))
            {
                Assert.Throws<Pop3Exception>(() => Pop3Client.ReadPop3Line(reader));
            }
        }

        [Fact]
        public void DefaultTimeoutsAreThirtySeconds()
        {
            Assert.Equal(30000, Pop3Client.DefaultTimeoutMilliseconds);
            Assert.Equal(64 * 1024, Pop3Client.MaxLineLength);
            Assert.Equal(16 * 1024 * 1024, Pop3Client.MaxMessageLength);
            Assert.Equal(100000, Pop3Client.MaxListEntries);
        }

        [Fact]
        public void ADotTerminatedListIsParsed()
        {
            using (StringReader reader = new StringReader("1 10\r\n2 20\r\n.\r\n"))
            {
                Pop3MessageInfo[] list = Pop3Client.ReadPop3List(reader, 8);

                Assert.Equal(2, list.Length);
                Assert.Equal(1, list[0].MessageNumber);
                Assert.Equal(10, list[0].MessageSize);
                Assert.Equal(2, list[1].MessageNumber);
                Assert.Equal(20, list[1].MessageSize);
            }
        }

        [Fact]
        public void AnOversizedListIsRejected()
        {
            using (StringReader reader = new StringReader("1 10\r\n2 20\r\n.\r\n"))
            {
                Assert.Throws<Pop3Exception>(() => Pop3Client.ReadPop3List(reader, 1));
            }
        }

        [Fact]
        public void ADotTerminatedMessageIsDecoded()
        {
            using (StringReader reader = new StringReader("From: a\r\n..dotted\r\n.\r\n"))
            {
                byte[] body = Pop3Client.ReadPop3MessageBody(reader, 1024);

                Assert.Equal("From: a\r\n.dotted\r\n", Encoding.Latin1.GetString(body));
            }
        }

        [Fact]
        public void AnOversizedMessageBodyIsRejected()
        {
            using (StringReader reader = new StringReader("aaaa\r\nbbbb\r\n.\r\n"))
            {
                Assert.Throws<Pop3Exception>(() => Pop3Client.ReadPop3MessageBody(reader, 8));
            }
        }
    }
}
