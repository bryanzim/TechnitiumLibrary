using System;
using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetProxyEphemeralAuthTests
    {
        [Fact]
        public void GetProxyCreatesAnAuthenticatedLoopbackRelay()
        {
            using (SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1)))
            {
                Uri proxyUri = proxy.GetProxy(new Uri("https://example.com/"));
                Assert.Equal(Uri.UriSchemeHttp, proxyUri.Scheme);
                Assert.True(IPAddress.IsLoopback(IPAddress.Parse(proxyUri.Host)));

                NetworkCredential cred = proxy.EphemeralProxyCredential;
                Assert.NotNull(cred);
                Assert.False(string.IsNullOrEmpty(cred.Password));

                ICredentials webCreds = ((IWebProxy)proxy).Credentials;
                Assert.Same(cred, webCreds.GetCredential(proxyUri, "BASIC"));
            }
        }
    }
}
