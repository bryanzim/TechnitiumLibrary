using System;
using System.Text.Json;
using TechnitiumLibrary;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JsonEnumValueTests
    {
        enum Sample
        {
            Alpha = 1,
            Beta = 2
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
    }
}
