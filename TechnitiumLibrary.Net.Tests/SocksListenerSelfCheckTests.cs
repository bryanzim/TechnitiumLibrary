using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksListenerSelfCheckTests
    {
        [Fact]
        public async Task ListenerOnAnyRejectsLoopbackEvenWhenAcceptedSocketIsNotLoopback()
        {
            // Regression: using the accepted socket's concrete address as proxyLocal would allow
            // CONNECT 127.0.0.1:<port> when the client reached the Any listener via a LAN address.
            IPEndPoint listener = new IPEndPoint(IPAddress.Any, 1080);

            await Assert.ThrowsAsync<HttpProxyServerException>(() =>
                HttpProxyServer.ResolveDestinationNotSelfAsync(new IPEndPoint(IPAddress.Loopback, 1080), listener, resolveHostnames: false));
        }
    }
}
