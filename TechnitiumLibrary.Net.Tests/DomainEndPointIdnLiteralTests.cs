using System;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DomainEndPointIdnLiteralTests
    {
        // IdnMapping folds fullwidth digits (U+FF10..U+FF19) and the ideographic full stop (U+3002) into ASCII,
        // so these strings only turn into an IP literal after the IDN conversion.
        const string FullwidthLoopback = "\uFF11\uFF12\uFF17.\uFF10.\uFF10.\uFF11"; //127.0.0.1 in fullwidth digits
        const string FullwidthLoopbackIdeographicDots = "\uFF11\uFF12\uFF17\u3002\uFF10\u3002\uFF10\u3002\uFF11";
        const string FullwidthPrivate = "\uFF11\uFF10.\uFF10.\uFF10.\uFF11"; //10.0.0.1

        [Fact]
        public void FullwidthConversionProducesAnAsciiIpLiteral()
        {
            // guards the premise of the other tests
            Assert.Equal("127.0.0.1", TechnitiumLibrary.Net.Dns.DnsClient.ConvertDomainNameToAscii(FullwidthLoopback));
            Assert.Equal("127.0.0.1", TechnitiumLibrary.Net.Dns.DnsClient.ConvertDomainNameToAscii(FullwidthLoopbackIdeographicDots));
        }

        [Theory]
        [InlineData(FullwidthLoopback)]
        [InlineData(FullwidthLoopbackIdeographicDots)]
        [InlineData(FullwidthPrivate)]
        public void ConstructorRejectsIpLiteralsThatAppearAfterIdnConversion(string address)
        {
            Assert.Throws<ArgumentException>(() => new DomainEndPoint(address, 80));
        }

        [Theory]
        [InlineData(FullwidthLoopback)]
        [InlineData(FullwidthLoopbackIdeographicDots)]
        [InlineData(FullwidthPrivate)]
        public void SetterRejectsIpLiteralsThatAppearAfterIdnConversion(string address)
        {
            DomainEndPoint ep = new DomainEndPoint("example.com", 80);

            Assert.Throws<ArgumentException>(() => ep.Address = address);
            Assert.Equal("example.com", ep.Address);
        }

        [Theory]
        [InlineData(FullwidthLoopback)]
        [InlineData(FullwidthLoopbackIdeographicDots)]
        [InlineData(FullwidthLoopback + ":8080")]
        [InlineData(FullwidthPrivate)]
        public void TryParseRejectsIpLiteralsThatAppearAfterIdnConversion(string value)
        {
            Assert.False(DomainEndPoint.TryParse(value, out DomainEndPoint? ep));
            Assert.Null(ep);
        }

        [Fact]
        public void TryParseDoesNotThrowOnAnUnconvertibleUnicodeName()
        {
            Assert.False(DomainEndPoint.TryParse("a\uD800b.example", out DomainEndPoint? ep));
            Assert.Null(ep);
        }

        [Fact]
        public void PlainAsciiIpLiteralsAreStillRejected()
        {
            Assert.Throws<ArgumentException>(() => new DomainEndPoint("127.0.0.1", 80));
            Assert.False(DomainEndPoint.TryParse("127.0.0.1:80", out _));
        }

        [Fact]
        public void LegitimateInternationalNamesAreStillAccepted()
        {
            DomainEndPoint ep = new DomainEndPoint("b\u00FCcher.example", 443);
            Assert.Equal("xn--bcher-kva.example", ep.Address);

            Assert.True(DomainEndPoint.TryParse("b\u00FCcher.example:443", out DomainEndPoint? parsed));
            Assert.Equal("xn--bcher-kva.example", parsed!.Address);

            // digits in a normal name are fine as long as the whole name is not an IP literal
            Assert.Equal("\u0031\u0032\u0033.example", new DomainEndPoint("\uFF11\uFF12\uFF13.example", 80).Address);
        }
    }
}
