using System.Net;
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
    }
}
