using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyConnectHeaderTimeoutTests
    {
        [Fact]
        public void ConnectHeaderReadsHaveADefaultDeadline()
        {
            Assert.Equal(30000, HttpProxy.DefaultConnectHeaderTimeoutMilliseconds);
        }
    }
}
