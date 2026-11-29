using System.IO;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SvcbInvalidKeyTests
    {
        [Fact]
        public void SvcbKey65535IsRejected()
        {
            // priority(2) + root target(1) + key 65535(2) + empty value length(2)
            byte[] wire = new byte[]
            {
                0x00, 0x07,
                0x00, 0x01,
                0x00,
                0xFF, 0xFF,
                0x00, 0x00
            };

            DnsClientException ex = Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire, writable: false)));
            Assert.Contains("65535", ex.Message);
        }
    }
}
