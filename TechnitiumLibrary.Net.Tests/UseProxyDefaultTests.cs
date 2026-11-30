using System.Net;
using System.Net.Http;
using TechnitiumLibrary.Net.BitTorrent;
using TechnitiumLibrary.Net.Http.Client;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UseProxyDefaultTests
    {
        [Fact]
        public void HttpClientNetworkHandlerDoesNotUseTheSystemProxy()
        {
            using (HttpClientNetworkHandler handler = new HttpClientNetworkHandler())
            {
                SocketsHttpHandler inner = Assert.IsType<SocketsHttpHandler>(handler.InnerHandler);
                Assert.False(inner.UseProxy);
            }
        }

        [Fact]
        public void HttpTrackerClientDoesNotUseTheSystemProxyWithoutAProxy()
        {
            using (SocketsHttpHandler handler = HttpTrackerClient.CreateHandler(null))
            {
                Assert.False(handler.UseProxy);
                Assert.Null(handler.Proxy);
            }
        }

        [Fact]
        public void HttpTrackerClientUsesTheConfiguredProxy()
        {
            NetProxy proxy = NetProxy.CreateHttpProxy("127.0.0.1", 8080);

            using (SocketsHttpHandler handler = HttpTrackerClient.CreateHandler(proxy))
            {
                Assert.True(handler.UseProxy);
                Assert.Same(proxy, handler.Proxy);
            }
        }
    }
}
