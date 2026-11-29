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
        public void DefaultTimeoutsAreThirtySeconds()
        {
            Assert.Equal(30000, Pop3Client.DefaultTimeoutMilliseconds);
            Assert.Equal(64 * 1024, Pop3Client.MaxLineLength);
            Assert.Equal(16 * 1024 * 1024, Pop3Client.MaxMessageLength);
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
