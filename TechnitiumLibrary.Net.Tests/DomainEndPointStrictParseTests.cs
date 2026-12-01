using System;
using System.Globalization;
using System.Threading;
using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DomainEndPointStrictParseTests
    {
        [Theory]
        [InlineData("example.com:+80")]
        [InlineData("example.com:-1")]
        [InlineData("example.com: 80")]
        [InlineData("example.com:80 ")]
        [InlineData("example.com:0x50")]
        [InlineData("example.com:1,0")]
        [InlineData("example.com:65536")]
        [InlineData("example.com:\u0668\u0660")] //arabic-indic digits
        [InlineData("example.com:")]
        public void TryParseRejectsSignedSpacedAndNonAsciiPorts(string value)
        {
            Assert.False(DomainEndPoint.TryParse(value, out _));
        }

        [Fact]
        public void NullValueThrowsArgumentNullException()
        {
            Assert.Throws<ArgumentNullException>(() => DomainEndPoint.TryParse(null, out _));
        }

        [Theory]
        [InlineData("example.com:80", 80)]
        [InlineData("example.com:0", 0)]
        [InlineData("example.com:65535", 65535)]
        [InlineData("example.com", 0)]
        public void TryParseStillAcceptsPlainPorts(string value, int port)
        {
            Assert.True(DomainEndPoint.TryParse(value, out DomainEndPoint ep));
            Assert.Equal("example.com", ep.Address);
            Assert.Equal(port, ep.Port);
        }

        [Fact]
        public void PortParsingIsIndependentOfTheCurrentCulture()
        {
            CultureInfo original = CultureInfo.CurrentCulture;
            try
            {
                //a culture with a non-default negative sign must not make a signed port parse
                CultureInfo culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
                culture.NumberFormat.NegativeSign = "~";
                culture.NumberFormat.PositiveSign = "^";
                CultureInfo.CurrentCulture = culture;

                Assert.False(DomainEndPoint.TryParse("example.com:^80", out _));
                Assert.False(DomainEndPoint.TryParse("example.com:~1", out _));
                Assert.True(DomainEndPoint.TryParse("example.com:80", out DomainEndPoint ep));
                Assert.Equal(80, ep.Port);
            }
            finally
            {
                CultureInfo.CurrentCulture = original;
            }
        }

        [Theory]
        [InlineData("*.example.com")]
        [InlineData("*")]
        [InlineData("a.*.example.com")]
        [InlineData("a/b.example.com")]
        [InlineData("0/25.2.0.192.in-addr.arpa")]
        [InlineData("example.com/")]
        public void HostNamesWithWildcardOrPathCharactersAreRejected(string host)
        {
            Assert.Throws<DnsClientException>(() => new DomainEndPoint(host, 80));

            DomainEndPoint ep = new DomainEndPoint("example.com", 80);
            Assert.Throws<DnsClientException>(() => ep.Address = host);
            Assert.Equal("example.com", ep.Address);

            Assert.False(DomainEndPoint.TryParse(host, out _));
            Assert.False(DomainEndPoint.TryParse(host + ":80", out _));
        }

        [Theory]
        [InlineData("example.com")]
        [InlineData("_dmarc.example.com")]
        [InlineData("xn--bcher-kva.example")]
        [InlineData("host-1.sub.example.com")]
        public void OrdinaryHostNamesAreStillAccepted(string host)
        {
            Assert.Equal(host, new DomainEndPoint(host, 443).Address);
            Assert.True(DomainEndPoint.TryParse(host + ":443", out _));
        }

        [Fact]
        public void DnsNameValidationStillAllowsWildcardAndSlashForRecordNames()
        {
            //the stricter host rule must not leak into the shared DNS owner name validation
            Assert.True(DnsClient.IsDomainNameValid("*.example.com"));
            Assert.True(DnsClient.IsDomainNameValid("0/25.2.0.192.in-addr.arpa"));
        }

        [Fact]
        public void ABadReferralNameServerIsSkippedInsteadOfThrowing()
        {
            Assert.False(DomainEndPoint.IsNetworkHostNameValid("*"));
            Assert.False(DomainEndPoint.IsNetworkHostNameValid("ns/1.example"));
            Assert.True(DomainEndPoint.IsNetworkHostNameValid("ns1.example"));
        }
    }
}
