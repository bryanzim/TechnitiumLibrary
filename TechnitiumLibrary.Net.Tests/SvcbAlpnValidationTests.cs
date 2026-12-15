using System.IO;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // SVCB wire validation: empty alpn, zero-length id, non-empty no-default-alpn, non-increasing keys.
    public sealed class SvcbAlpnValidationTests
    {
        [Fact]
        public void EmptyAlpnValueIsRejected()
        {
            // RDLENGTH + priority=1, target=., alpn key with empty value
            byte[] wire = new byte[]
            {
                0x00, 0x07,
                0x00, 0x01,
                0x00,
                0x00, 0x01,
                0x00, 0x00
            };

            DnsClientException ex = Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire, writable: false)));
            Assert.Contains("alpn value must contain at least one id", ex.Message);
        }

        [Fact]
        public void ZeroLengthAlpnIdIsRejected()
        {
            // RDLENGTH + priority=1, target=., alpn value = one zero-length id
            byte[] wire = new byte[]
            {
                0x00, 0x08,
                0x00, 0x01,
                0x00,
                0x00, 0x01,
                0x00, 0x01,
                0x00
            };

            DnsClientException ex = Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire, writable: false)));
            Assert.Contains("alpn id must contain at least one octet", ex.Message);
        }

        [Fact]
        public void NonEmptyNoDefaultAlpnIsRejected()
        {
            // RDLENGTH + priority=1, target=., no-default-alpn with non-empty value (one alpn id "a")
            byte[] wire = new byte[]
            {
                0x00, 0x09,
                0x00, 0x01,
                0x00,
                0x00, 0x02,
                0x00, 0x02,
                0x01, 0x61
            };

            DnsClientException ex = Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire, writable: false)));
            Assert.Contains("no-default-alpn value must be empty", ex.Message);
        }

        [Fact]
        public void ParameterKeysMustBeStrictlyIncreasing()
        {
            // RDLENGTH + priority=1, target=., port then alpn (keys 3 then 1)
            byte[] wire = new byte[]
            {
                0x00, 0x0F,
                0x00, 0x01,
                0x00,
                0x00, 0x03,
                0x00, 0x02,
                0x01, 0xBB,
                0x00, 0x01,
                0x00, 0x02,
                0x01, 0x68
            };

            DnsClientException ex = Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire, writable: false)));
            Assert.Contains("strictly increasing order", ex.Message);
        }
    }
}
