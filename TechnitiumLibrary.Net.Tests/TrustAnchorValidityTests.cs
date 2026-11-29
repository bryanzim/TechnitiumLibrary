using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Xml;
using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TrustAnchorValidityTests
    {
        [Fact]
        public void AFutureValidFromIsNotActiveYet()
        {
            DateTimeOffset now = DateTimeOffset.ParseExact("2026-11-29T13:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);
            DateTimeOffset validFrom = DateTimeOffset.ParseExact("2026-11-29T14:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);

            Assert.False(DnsClient.IsTrustAnchorActive(now, validFrom, null));
        }

        [Fact]
        public void AnElapsedValidUntilIsExpired()
        {
            DateTimeOffset now = DateTimeOffset.ParseExact("2026-11-29T13:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);
            DateTimeOffset validUntil = DateTimeOffset.ParseExact("2026-11-29T12:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);

            Assert.False(DnsClient.IsTrustAnchorActive(now, null, validUntil));
        }

        [Fact]
        public void AnOffsetValidUntilStillActiveInUtcIsAccepted()
        {
            // The old DateTime.ParseExact+UtcNow path treated 14:00Z as Local 09:00 on UTC-5
            // and compared raw ticks against 13:00Z, wrongly marking this window expired.
            DateTimeOffset now = DateTimeOffset.ParseExact("2026-11-29T13:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);
            DateTimeOffset validUntil = DateTimeOffset.ParseExact("2026-11-29T14:00:00+00:00", DnsClient.TrustAnchorDateFormat, CultureInfo.InvariantCulture);

            Assert.True(DnsClient.IsTrustAnchorActive(now, null, validUntil));
        }

        [Fact]
        public void MissingBoundsAreTreatedAsOpen()
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;

            Assert.True(DnsClient.IsTrustAnchorActive(now, null, null));
        }

        [Fact]
        public void TrustAnchorXmlLoadsWithoutADocumentType()
        {
            byte[] xml = Encoding.UTF8.GetBytes("<TrustAnchor><KeyDigest id=\"x\"/></TrustAnchor>");

            using (MemoryStream stream = new MemoryStream(xml))
            {
                XmlDocument document = DnsClient.LoadXmlDocument(stream);
                Assert.NotNull(document.SelectSingleNode("//KeyDigest"));
            }
        }

        [Fact]
        public void TrustAnchorXmlRejectsADocumentTypeDeclaration()
        {
            string xml = "<!DOCTYPE x [<!ENTITY a \"aaaaaaaaaa\">]><x>&a;</x>";

            using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml)))
            {
                Assert.ThrowsAny<XmlException>(() => DnsClient.LoadXmlDocument(stream));
            }
        }
    }
}
