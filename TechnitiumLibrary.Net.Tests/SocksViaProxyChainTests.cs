using System;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksViaProxyChainTests
    {
        [Fact]
        public async Task UdpAssociateRejectsChainedViaProxy()
        {
            using SocksProxy hop1 = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));
            using SocksProxy hop2 = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1081));
            hop2.ViaProxy = hop1;

            await Assert.ThrowsAsync<NotSupportedException>(() => hop2.UdpAssociateAsync());
            await Assert.ThrowsAsync<NotSupportedException>(() => hop2.CreateUdpTunnelProxyAsync(new IPEndPoint(IPAddress.Loopback, 53)));
        }

        [Fact]
        public void ViaProxySetterRejectsCycles()
        {
            using SocksProxy a = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));
            using SocksProxy b = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1081));

            a.ViaProxy = b;
            Assert.Throws<ArgumentException>(() => b.ViaProxy = a);
            Assert.Throws<ArgumentException>(() => a.ViaProxy = a);
            Assert.True(NetProxy.WouldCreateViaProxyCycle(a, a));
            Assert.True(NetProxy.WouldCreateViaProxyCycle(b, a));
            Assert.False(NetProxy.WouldCreateViaProxyCycle(b, null));
        }
    }
}
