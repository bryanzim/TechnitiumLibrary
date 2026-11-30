using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class WildcardListenerSelfDestinationTests
    {
        static readonly IPAddress HostAddress = IPAddress.Parse("192.0.2.10");
        static readonly IPAddress HostAddressV6 = IPAddress.Parse("2001:db8::10");

        static bool IsHostAddress(IPAddress address)
        {
            return address.Equals(HostAddress) || address.Equals(HostAddressV6);
        }

        static bool IsSelf(IPAddress address, int port, IPEndPoint proxy)
        {
            return HttpProxyServer.IsSelfDestination(new IPEndPoint(address, port), proxy, IsHostAddress);
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("::")]
        public void WildcardListenerIsReachedThroughAddressesTheHostOwns(string listener)
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Parse(listener), 8080);

            Assert.True(IsSelf(HostAddress, 8080, proxy));
            Assert.True(IsSelf(HostAddressV6, 8080, proxy));
            Assert.True(IsSelf(IPAddress.Parse("::ffff:192.0.2.10"), 8080, proxy)); //mapped form of an owned address
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("::")]
        public void WildcardListenerDoesNotBlockRemoteHostsOnTheSamePort(string listener)
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Parse(listener), 8080);

            Assert.False(IsSelf(IPAddress.Parse("203.0.113.9"), 8080, proxy));
            Assert.False(IsSelf(IPAddress.Parse("2001:db8:ffff::9"), 8080, proxy));
            Assert.False(IsSelf(IPAddress.Parse("93.184.216.34"), 8080, proxy));
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("::")]
        public void WildcardListenerStillBlocksLoopbackAndUnspecifiedWithoutAnInterfaceLookup(string listener)
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Parse(listener), 8080);
            Func<IPAddress, bool> never = address => false;

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy, never));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.IPv6Loopback, 8080), proxy, never));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("::ffff:127.0.0.1"), 8080), proxy, never));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("127.8.9.10"), 8080), proxy, never));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Any, 8080), proxy, never));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.IPv6Any, 8080), proxy, never));
        }

        [Fact]
        public void WildcardListenerOnlyMatchesTheListenerPort()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Any, 8080);

            Assert.False(IsSelf(HostAddress, 8081, proxy));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 9), proxy, IsHostAddress));
        }

        [Fact]
        public void SpecificListenerKeepsItsExactAddressRules()
        {
            IPEndPoint proxy = new IPEndPoint(HostAddress, 8080);
            Func<IPAddress, bool> everything = address => true;

            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(HostAddress, 8080), proxy, everything));
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Parse("192.0.2.11"), 8080), proxy, everything)); //another address is not consulted for a specific listener
            Assert.False(HttpProxyServer.IsSelfDestination(new IPEndPoint(IPAddress.Loopback, 8080), proxy, everything)); //listener is not bound to loopback
        }

        [Fact]
        public void ResolvedAddressOverloadHonoursTheLocalAddressCheck()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Any, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(HostAddress, 8080, proxy, IsHostAddress));
            Assert.False(HttpProxyServer.IsSelfDestination(IPAddress.Parse("203.0.113.9"), 8080, proxy, IsHostAddress));
        }

        [Fact]
        public void DomainEndPointsKeepTheirHostNameRule()
        {
            IPEndPoint proxy = new IPEndPoint(IPAddress.Any, 8080);

            Assert.True(HttpProxyServer.IsSelfDestination(new DomainEndPoint("localhost", 8080), proxy, IsHostAddress));
            Assert.False(HttpProxyServer.IsSelfDestination(new DomainEndPoint("example.com", 8080), proxy, IsHostAddress));
        }

        [Fact]
        public void RealInterfaceAddressesAreRecognisedAsLocal()
        {
            Assert.True(HttpProxyServer.IsLocalInterfaceAddress(IPAddress.Loopback));
            Assert.True(HttpProxyServer.IsLocalInterfaceAddress(IPAddress.IPv6Loopback));
            Assert.False(HttpProxyServer.IsLocalInterfaceAddress(IPAddress.Parse("203.0.113.9"))); //TEST-NET-3 is never assigned to a host

            IPAddress owned = NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(nic => nic.GetIPProperties().UnicastAddresses)
                .Select(unicast => unicast.Address)
                .FirstOrDefault(address => !IPAddress.IsLoopback(address));

            if (owned is null)
                return; //no non-loopback address on this machine

            Assert.True(HttpProxyServer.IsLocalInterfaceAddress(owned));
            Assert.True(HttpProxyServer.IsSelfDestination(new IPEndPoint(owned, 8080), new IPEndPoint(IPAddress.IPv6Any, 8080)));
        }
    }
}
