using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksHandshakeTimeoutTests
    {
        [Fact]
        public void DefaultHandshakeTimeoutIsThirtySeconds()
        {
            Assert.Equal(30000, SocksProxy.DefaultHandshakeTimeoutMilliseconds);
        }
    }
}
