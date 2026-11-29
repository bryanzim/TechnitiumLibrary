using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksBindInterfaceTests
    {
        [Fact]
        public async System.Threading.Tasks.Task BindHandlerPrefersControlSocketAddress()
        {
            DefaultProxyServerConnectionManager manager = new DefaultProxyServerConnectionManager();
            using (IProxyServerBindHandler handler = await manager.GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Loopback))
            {
                Assert.Equal(SocksProxyReplyCode.Succeeded, handler.ReplyCode);
                IPEndPoint local = Assert.IsType<IPEndPoint>(handler.ProxyLocalEndPoint);
                Assert.True(IPAddress.IsLoopback(local.Address));
            }
        }
    }
}
