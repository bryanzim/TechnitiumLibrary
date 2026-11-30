using System;
using System.Text.Json;
using TechnitiumLibrary;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JsonEnumValueTests
    {
        public enum Sample
        {
            Alpha = 1,
            Beta = 2,
            Tls13 = 3,
            Http2Only = 4
        }

        [Fact]
        public void NamedEnumValuesAreAccepted()
        {
            using (JsonDocument document = JsonDocument.Parse("{\"x\":\"Beta\"}"))
            {
                Assert.Equal(Sample.Beta, document.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }
        }

        [Fact]
        public void NumericAndUndefinedEnumValuesAreRejected()
        {
            using (JsonDocument numeric = JsonDocument.Parse("{\"x\":\"99\"}"))
            {
                Assert.Throws<FormatException>(() => numeric.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }

            using (JsonDocument combined = JsonDocument.Parse("{\"x\":\"Alpha,Beta\"}"))
            {
                Assert.Throws<FormatException>(() => combined.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }

            using (JsonDocument unknown = JsonDocument.Parse("{\"x\":\"Gamma\"}"))
            {
                Assert.Throws<FormatException>(() => unknown.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }
        }

        [Theory]
        [InlineData("Tls13", Sample.Tls13)]
        [InlineData("tls13", Sample.Tls13)]
        [InlineData("Http2Only", Sample.Http2Only)]
        [InlineData("  Beta  ", Sample.Beta)]
        public void NamesContainingDigitsAreAccepted(string text, Sample expected)
        {
            using (JsonDocument document = JsonDocument.Parse("{\"x\":\"" + text + "\"}"))
            {
                Assert.Equal(expected, document.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }
        }

        [Theory]
        [InlineData("3")]
        [InlineData("+3")]
        [InlineData("-1")]
        [InlineData(" 3")]
        [InlineData("Tls13,Beta")]
        [InlineData("Beta,")]
        [InlineData("Tls14")]
        public void NumericSignedCommaAndUndefinedTextIsRejected(string text)
        {
            using (JsonDocument document = JsonDocument.Parse("{\"x\":\"" + text + "\"}"))
            {
                Assert.Throws<FormatException>(() => document.RootElement.GetPropertyEnumValue("x", Sample.Alpha));
            }
        }
    }
}
