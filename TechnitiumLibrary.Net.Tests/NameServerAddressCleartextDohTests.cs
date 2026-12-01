using System;
using System.IO;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NameServerAddressCleartextDohTests
    {
        [Fact]
        public void ParseRejectsCleartextHttpByDefault()
        {
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("http://dns.example/dns-query"));
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("HTTP://dns.example/dns-query", DnsTransportProtocol.Https));
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("http://dns.example/dns-query (1.2.3.4)"));
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("http://1.2.3.4/dns-query"));
        }

        [Fact]
        public void ConstructorsRejectCleartextHttpByDefault()
        {
            Uri uri = new Uri("http://dns.example/dns-query");

            Assert.Throws<ArgumentException>(() => new NameServerAddress(uri));
            Assert.Throws<ArgumentException>(() => new NameServerAddress(uri, IPAddress.Loopback));
        }

        [Fact]
        public void HttpsAndH3StillParse()
        {
            Assert.Equal(DnsTransportProtocol.Https, NameServerAddress.Parse("https://dns.example/dns-query").Protocol);
            Assert.Equal(DnsTransportProtocol.Https, NameServerAddress.Parse("h3://dns.example/dns-query").Protocol);
            Assert.NotNull(new NameServerAddress(new Uri("https://dns.example/dns-query")).DoHEndPoint);
        }

        [Fact]
        public void ExplicitOptInAllowsCleartextHttp()
        {
            NameServerAddress parsed = NameServerAddress.Parse("http://127.0.0.1:8053/dns-query", allowInsecureHttp: true);
            NameServerAddress ctor = new NameServerAddress(new Uri("http://dns.example/dns-query"), allowInsecureHttp: true);

            Assert.True(parsed.AllowInsecureHttp);
            Assert.True(ctor.AllowInsecureHttp);
            Assert.True(parsed.Clone(new IPEndPoint(IPAddress.Loopback, 8053)).AllowInsecureHttp);
        }

        [Fact]
        public void HttpsClientConnectionRefusesCleartextUnlessOptedIn()
        {
            NameServerAddress optedIn = new NameServerAddress(new Uri("http://dns.example/dns-query"), allowInsecureHttp: true);
            NameServerAddress secure = new NameServerAddress(new Uri("https://dns.example/dns-query"));

            HttpsClientConnection.ValidateDohScheme(secure);
            HttpsClientConnection.ValidateDohScheme(optedIn);

            Assert.Throws<ArgumentException>(() => NameServerAddress.ValidateDohScheme(new Uri("http://dns.example/dns-query"), allowInsecureHttp: false));
            Assert.Throws<ArgumentException>(() => NameServerAddress.ValidateDohScheme(new Uri("ftp://dns.example/dns-query"), allowInsecureHttp: true));
        }

        [Fact]
        public void WriteToPersistsAllowInsecureHttp()
        {
            NameServerAddress optedIn = NameServerAddress.Parse("http://127.0.0.1:8053/dns-query", allowInsecureHttp: true);

            using (MemoryStream ms = new MemoryStream())
            {
                using (BinaryWriter bW = new BinaryWriter(ms, System.Text.Encoding.UTF8, true))
                    optedIn.WriteTo(bW);

                ms.Position = 0;

                using (BinaryReader bR = new BinaryReader(ms))
                {
                    NameServerAddress restored = new NameServerAddress(bR);
                    Assert.True(restored.AllowInsecureHttp);
                    Assert.Equal(DnsTransportProtocol.Https, restored.Protocol);
                }
            }
        }

        [Fact]
        public void ApplyInsecureHttpPolicyRevokesCleartextOptIn()
        {
            NameServerAddress optedIn = NameServerAddress.Parse("http://127.0.0.1:8053/dns-query", allowInsecureHttp: true);
            NameServerAddress https = NameServerAddress.Parse("https://dns.example/dns-query");

            Assert.Same(https, https.ApplyInsecureHttpPolicy(false));
            Assert.Throws<ArgumentException>(() => optedIn.ApplyInsecureHttpPolicy(false));
            Assert.Same(optedIn, optedIn.ApplyInsecureHttpPolicy(true));
        }

        [Fact]
        public void CreatePartialRecordDataDoesNotValidateCleartextDoh()
        {
            DnsForwarderRecordData partial = DnsForwarderRecordData.CreatePartialRecordData(DnsTransportProtocol.Https, "http://127.0.0.1:8053/dns-query");
            DnsForwarderRecordData full = new DnsForwarderRecordData(DnsTransportProtocol.Https, "http://127.0.0.1:8053/dns-query", false, DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, 0, allowInsecureHttp: true);

            Assert.Equal("http://127.0.0.1:8053/dns-query", partial.Forwarder);
            //AuthZone/WebService compare via partial.Equals(existing full RDATA)
            Assert.True(partial.Equals(full));
        }
    }
}
