using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpAssociateBindTests
    {
        [Fact]
        public void AnUnspecifiedUdpBindUsesTheClientFacingAddress()
        {
            IPEndPoint facing = new IPEndPoint(IPAddress.Parse("203.0.113.10"), 1080);
            IPEndPoint bound = new IPEndPoint(IPAddress.Any, 43210);
            IPEndPoint reachable = SocksProxyServer.ReachableUdpAssociateEndPoint(facing, bound);

            Assert.Equal(IPAddress.Parse("203.0.113.10"), reachable.Address);
            Assert.Equal(43210, reachable.Port);

            IPEndPoint v6 = SocksProxyServer.ReachableUdpAssociateEndPoint(new IPEndPoint(IPAddress.Parse("2001:db8::10"), 1080), new IPEndPoint(IPAddress.IPv6Any, 50));
            Assert.Equal(IPAddress.Parse("2001:db8::10"), v6.Address);
            Assert.Equal(50, v6.Port);

            IPEndPoint specific = new IPEndPoint(IPAddress.Parse("198.51.100.8"), 9);
            Assert.Same(specific, SocksProxyServer.ReachableUdpAssociateEndPoint(facing, specific));

            IPEndPoint fallback = SocksProxyServer.ReachableUdpAssociateEndPoint(new IPEndPoint(IPAddress.Any, 1), new IPEndPoint(IPAddress.Any, 77));
            Assert.Equal(IPAddress.Loopback, fallback.Address);
            Assert.Equal(77, fallback.Port);
            Assert.False(SocksProxyServer.IsUnspecifiedAddress(fallback.Address));
        }

        [Fact]
        public void AClientReplacesAnUnspecifiedRelayWithTheTcpRemoteAddress()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Parse("203.0.113.8"), 1080);
            EndPoint rewritten = SocksProxyServer.ReplaceUnreachableBindEndPoint(new IPEndPoint(IPAddress.Any, 40000), proxy);
            IPEndPoint relay = Assert.IsType<IPEndPoint>(rewritten);

            Assert.Equal(proxy.Address, relay.Address);
            Assert.Equal(40000, relay.Port);

            EndPoint v6 = SocksProxyServer.ReplaceUnreachableBindEndPoint(new IPEndPoint(IPAddress.IPv6Any, 12), new IPEndPoint(IPAddress.Parse("2001:db8::8"), 1080));
            Assert.Equal(IPAddress.Parse("2001:db8::8"), Assert.IsType<IPEndPoint>(v6).Address);

            IPEndPoint concrete = new IPEndPoint(IPAddress.Parse("198.51.100.4"), 9);
            Assert.Same(concrete, SocksProxyServer.ReplaceUnreachableBindEndPoint(concrete, proxy));
            Assert.Same(concrete, SocksProxyServer.ReplaceUnreachableBindEndPoint(concrete, null));
        }

        [Fact]
        public async Task UdpAssociateDoesNotAdvertiseAnUnspecifiedAddress()
        {
            using (SocksProxyServer server = new SocksProxyServer(new IPEndPoint(IPAddress.Any, 0)))
            {
                SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, server.LocalEndPoint.Port));
                using (SocksProxyUdpAssociateHandler associate = await proxy.UdpAssociateAsync())
                {
                    IPEndPoint relay = Assert.IsType<IPEndPoint>(associate.ProxyUdpRelayEndPoint);
                    Assert.False(SocksProxyServer.IsUnspecifiedAddress(relay.Address));
                    Assert.NotEqual(0, relay.Port);
                }
            }
        }
    }
}
