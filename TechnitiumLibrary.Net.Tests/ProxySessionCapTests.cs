using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxySessionCapTests
    {
        [Fact]
        public void DefaultMaxSessionsIsPositive()
        {
            Assert.Equal(1024, HttpProxyServer.DefaultMaxSessions);
            Assert.True(HttpProxyServer.ForwardBodyIdleTimeoutMilliseconds > 0);
        }

        [Fact]
        public void MaxSessionsBelowOneIsRejected()
        {
            Assert.Throws<System.ArgumentOutOfRangeException>(() => new HttpProxyServer(maxSessions: 0));
            Assert.Throws<System.ArgumentOutOfRangeException>(() => new SocksProxyServer(maxSessions: 0));
        }
    }
}
