using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DsDigestSupportTests
    {
        [Fact]
        public void Sha1DigestTypeIsNotTrustedForValidation()
        {
            Assert.False(DnsDSRecordData.IsDigestTypeSupported(DnssecDigestType.SHA1));
            Assert.True(DnsDSRecordData.IsDigestTypeSupported(DnssecDigestType.SHA256));
            Assert.True(DnsDSRecordData.IsDigestTypeSupported(DnssecDigestType.SHA384));
        }
    }
}
