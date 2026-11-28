using System;
using TechnitiumLibrary.Net.Tor;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TorControllerTests
    {
        [Theory]
        [InlineData("user")]
        [InlineData("ED25519-V3:abc+/=def")]
        [InlineData("abcdefghijklmnopqrstuv234567")]
        [InlineData("p@ss:word")]
        [InlineData("DOMAIN\\user")]
        public void TorTokensAllowOrdinaryValues(string value)
        {
            TorController.ValidateTorToken(value, "value", true);
        }

        [Theory]
        [InlineData("user name", "privateKey")]
        [InlineData("user\nSIGNAL SHUTDOWN", "UserName")]
        [InlineData("user\r\n", "Password")]
        [InlineData("user\tname", "serviceId")]
        [InlineData("say\"quote", "clientBasicAuthUser")]
        [InlineData("has\u0000null", "clientBasicAuthCookie")]
        public void TorTokensRejectControlInjection(string value, string paramName)
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() => TorController.ValidateTorToken(value, paramName, true));
            Assert.Equal(paramName, ex.ParamName);
        }

        [Fact]
        public void TorTokensRejectMissingRequiredValues()
        {
            ArgumentNullException missing = Assert.Throws<ArgumentNullException>(() => TorController.ValidateTorToken(null, "serviceId", true));
            Assert.Equal("serviceId", missing.ParamName);

            ArgumentException empty = Assert.Throws<ArgumentException>(() => TorController.ValidateTorToken("", "privateKey", true));
            Assert.Equal("privateKey", empty.ParamName);

            TorController.ValidateTorToken(null, "clientBasicAuthCookie", false);
            TorController.ValidateTorToken("", "clientBasicAuthCookie", false);
        }
    }
}
