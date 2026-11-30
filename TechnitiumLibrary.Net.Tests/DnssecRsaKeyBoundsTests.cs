using System;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnssecRsaKeyBoundsTests
    {
        [Fact]
        public void OversizedExponentIsRejected()
        {
            byte[] raw = new byte[3 + DnssecRsaPublicKey.MaxExponentBytes + 1 + 128];
            raw[0] = 0;
            raw[1] = 0x02;
            raw[2] = 0x01; // 513 bytes
            Assert.Throws<DnsClientException>(() => new DnssecRsaPublicKey(raw));
        }

        [Fact]
        public void UndersizedModulusIsRejected()
        {
            byte[] raw = new byte[1 + 3 + (DnssecRsaPublicKey.MinModulusBytes - 1)];
            raw[0] = 3;
            Assert.Throws<DnsClientException>(() => new DnssecRsaPublicKey(raw));
        }
    }
}
