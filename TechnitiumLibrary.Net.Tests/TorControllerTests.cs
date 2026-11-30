using System;
using System.IO;
using System.Net;
using System.Text;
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
        [InlineData("DOMAIN/user")]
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
        [InlineData("hash#comment", "Password")]
        [InlineData("line\\continue", "UserName")]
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

        [Fact]
        public void SocksPortIsAlwaysPassedToTor()
        {
            Assert.Equal("--SocksPort 127.0.0.1:9050", TorController.FormatSocksPortArgument(null));
            Assert.Equal("--SocksPort 127.0.0.1:9150", TorController.FormatSocksPortArgument(new IPEndPoint(IPAddress.Loopback, 9150)));
            Assert.Equal("--SocksPort [::1]:9050", TorController.FormatSocksPortArgument(new IPEndPoint(IPAddress.IPv6Loopback, 9050)));
        }

        [Fact]
        public void ProxyCredentialsGoInTorrcNotOnTheCommandLine()
        {
            string lines = TorController.FormatProxyTorrcLines(TorProxyType.Http, "proxy.example", 8080, new NetworkCredential("alice", "secret"));

            Assert.Contains("HTTPProxy proxy.example:8080", lines);
            Assert.Contains("HTTPProxyAuthenticator alice:secret", lines);
            Assert.Equal(64 * 1024, TorController.MaxControlLineLength);
        }

        [Fact]
        public void TorControlLinesAreLengthCapped()
        {
            using (StringReader reader = new StringReader("250 OK\n"))
            {
                Assert.Equal("250 OK", TorController.ReadTorLine(reader, 64));
            }

            using (StringReader reader = new StringReader(new string('a', 20) + "\n"))
            {
                Assert.Throws<TorControllerException>(() => TorController.ReadTorLine(reader, 8));
            }
        }

        [Fact]
        public void LoneCarriageReturnsStillRespectTheControlLineCap()
        {
            StringBuilder payload = new StringBuilder(40);
            for (int i = 0; i < 20; i++)
            {
                payload.Append('\r');
                payload.Append('a');
            }
            payload.Append('\n');

            using (StringReader reader = new StringReader(payload.ToString()))
            {
                Assert.Throws<TorControllerException>(() => TorController.ReadTorLine(reader, 8));
            }
        }

        [Theory]
        [InlineData("C:\\Tor Browser\\data", "\"C:\\\\Tor Browser\\\\data\"")]
        [InlineData("/opt/tor/data", "\"/opt/tor/data\"")]
        [InlineData("/opt/\"quoted\"/data", "\"/opt/\\\"quoted\\\"/data\"")]
        public void QuoteTorrcValueQuotesAndEscapesPaths(string value, string expected)
        {
            Assert.Equal(expected, TorController.QuoteTorrcValue(value));
        }

        [Theory]
        [InlineData("/opt/tor\nControlPort 1")]
        [InlineData("/opt/tor\rControlPort 1")]
        [InlineData("/opt/tor\0")]
        public void QuoteTorrcValueRejectsLineBreaks(string value)
        {
            Assert.Throws<ArgumentException>(() => TorController.QuoteTorrcValue(value));
        }

        [Fact]
        public void TryDeleteTorrcRemovesAnExistingFile()
        {
            string path = Path.Combine(Path.GetTempPath(), "technitium-torrc-test-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(path, "HashedControlPassword x\n");

            TorController.TryDeleteTorrc(path);

            Assert.False(File.Exists(path));
            TorController.TryDeleteTorrc(path);
            TorController.TryDeleteTorrc(null);
        }

        [Fact]
        public void V3OnionBasicAuthIsRejected()
        {
            Assert.True(TorController.UsesV3OnionKey("NEW:BEST"));
            Assert.True(TorController.UsesV3OnionKey("ED25519-V3:abc"));
            Assert.False(TorController.UsesV3OnionKey("RSA1024:abc"));

            ArgumentException rejected = Assert.Throws<ArgumentException>(() => TorController.BuildAddOnionCommand("NEW:BEST", 80, null, "alice", "secret"));
            Assert.Equal("clientBasicAuthUser", rejected.ParamName);
            Assert.Throws<ArgumentException>(() => TorController.BuildAddOnionCommand("ed25519-v3:abc", 80, null, "alice", null));

            Assert.Equal("ADD_ONION NEW:BEST Port=80", TorController.BuildAddOnionCommand("NEW:BEST", 80, null, null, null));
            Assert.Equal("ADD_ONION RSA1024:abc Flags=BasicAuth Port=80,127.0.0.1:8080 ClientAuth=alice:secret", TorController.BuildAddOnionCommand("RSA1024:abc", 80, new IPEndPoint(IPAddress.Loopback, 8080), "alice", "secret"));
        }
    }
}
