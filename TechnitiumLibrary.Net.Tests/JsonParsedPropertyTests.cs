using System;
using System.Text.Json;
using TechnitiumLibrary;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JsonParsedPropertyTests
    {
        static T Get<T>(string json, Func<string, T> parse, T defaultValue)
        {
            using (JsonDocument document = JsonDocument.Parse(json))
            {
                return document.RootElement.GetPropertyValue("x", parse, defaultValue);
            }
        }

        [Fact]
        public void StringValueIsParsed()
        {
            Assert.Equal(7, Get("{\"x\":\"7\"}", int.Parse, -1));
        }

        [Fact]
        public void MissingOrNullPropertyReturnsDefault()
        {
            Assert.Equal(-1, Get("{}", int.Parse, -1));
            Assert.Equal(-1, Get("{\"x\":null}", int.Parse, -1));
        }

        [Theory]
        [InlineData("{\"x\":7}")]
        [InlineData("{\"x\":true}")]
        [InlineData("{\"x\":{}}")]
        [InlineData("{\"x\":[]}")]
        public void NonStringPropertyThrowsInsteadOfReturningDefault(string json)
        {
            Assert.Throws<InvalidOperationException>(() => Get(json, int.Parse, -1));
        }
    }
}
