using System.IO;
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
        }
    }
}
