using System;
using System.Net;
using System.Text;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyConnectHostTests
    {
        [Fact]
        public void ConnectRequestIncludesAHostHeader()
        {
            string request = HttpProxy.BuildConnectRequest(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 443), null);

            Assert.StartsWith("CONNECT 203.0.113.9:443 HTTP/1.0\r\n", request);
            Assert.Contains("Host: 203.0.113.9:443\r\n", request);
            Assert.EndsWith("\r\n\r\n", request);
        }

        [Fact]
        public void ConnectBasicAuthRejectsNonAsciiCredentials()
        {
            NetworkCredential credential = new NetworkCredential("usér", "pass");
            Assert.Throws<EncoderFallbackException>(() => HttpProxy.BuildConnectRequest(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 443), credential));
        }

        [Fact]
        public void ConnectBasicAuthEncodesAsciiCredentials()
        {
            NetworkCredential credential = new NetworkCredential("user", "pass");
            string request = HttpProxy.BuildConnectRequest(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 443), credential);
            string expected = Convert.ToBase64String(Encoding.ASCII.GetBytes("user:pass"));
            Assert.Contains("Proxy-Authorization: Basic " + expected + "\r\n", request);
        }
    }
}
