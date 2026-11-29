using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class PemLineLimitTests
    {
        [Fact]
        public void AHugePemLineIsRejected()
        {
            byte[] pem = Encoding.ASCII.GetBytes("-----BEGIN RSA PUBLIC KEY-----\n" + new string('A', 20 * 1024));

            using (MemoryStream stream = new MemoryStream(pem))
            {
                Assert.Throws<FormatException>(() => PEMFormat.ReadRSAPublicKey(stream));
            }
        }
    }
}
