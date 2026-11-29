using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class InterfaceBoundBindPreferTests
    {
        [Fact]
        public async System.Threading.Tasks.Task TwoArgBindIgnoresPreferAndKeepsConfiguredAddress()
        {
            InterfaceBoundProxyServerConnectionManager manager = new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback);

            // Prefer Any would open every interface on DefaultProxyServerConnectionManager; InterfaceBound must ignore it.
            using (IProxyServerBindHandler handler = await manager.GetBindHandlerAsync(AddressFamily.InterNetwork, IPAddress.Any))
            {
                Assert.Equal(SocksProxyReplyCode.Succeeded, handler.ReplyCode);
                IPEndPoint local = Assert.IsType<IPEndPoint>(handler.ProxyLocalEndPoint);
                Assert.True(IPAddress.IsLoopback(local.Address));
            }
        }
    }
}
