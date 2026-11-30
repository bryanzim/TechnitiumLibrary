using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class InterfaceBoundInterfaceMatchTests
    {
        static KeyValuePair<string, IPAddress> Nic(string name, string address)
        {
            return new KeyValuePair<string, IPAddress>(name, IPAddress.Parse(address));
        }

        [Fact]
        public void MatchingAddressResolvesToTheOwningInterfaceName()
        {
            byte[] name = InterfaceBoundProxyServerConnectionManager.ResolveBindToInterfaceName(
                IPAddress.Parse("192.0.2.10"),
                [Nic("lo", "127.0.0.1"), Nic("eth0", "198.51.100.5"), Nic("eth1", "192.0.2.10")]);

            Assert.Equal("eth1", Encoding.Latin1.GetString(name));
        }

        [Fact]
        public void IPv6AddressResolvesToTheOwningInterfaceName()
        {
            byte[] name = InterfaceBoundProxyServerConnectionManager.ResolveBindToInterfaceName(
                IPAddress.Parse("2001:db8::10"),
                [Nic("eth0", "192.0.2.10"), Nic("eth0", "2001:db8::10")]);

            Assert.Equal("eth0", Encoding.Latin1.GetString(name));
        }

        [Fact]
        public void AddressNoInterfaceOwnsIsRejected()
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() => InterfaceBoundProxyServerConnectionManager.ResolveBindToInterfaceName(
                IPAddress.Parse("203.0.113.77"),
                [Nic("lo", "127.0.0.1"), Nic("eth0", "198.51.100.5")]));

            Assert.Contains("203.0.113.77", ex.Message);
        }

        [Fact]
        public void NoInterfacesAtAllIsRejected()
        {
            Assert.Throws<ArgumentException>(() => InterfaceBoundProxyServerConnectionManager.ResolveBindToInterfaceName(IPAddress.Loopback, []));
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("::")]
        public void WildcardAddressStaysUnpinned(string address)
        {
            Assert.Null(InterfaceBoundProxyServerConnectionManager.ResolveBindToInterfaceName(IPAddress.Parse(address), [Nic("eth0", "198.51.100.5")]));
        }

        [Fact]
        public void ConstructorRejectsAnUnownedBindAddressOnUnix()
        {
            if (Environment.OSVersion.Platform != PlatformID.Unix)
                return; //interface pinning (and therefore the constructor check) only exists on Unix

            Assert.Throws<ArgumentException>(() => new InterfaceBoundProxyServerConnectionManager(IPAddress.Parse("203.0.113.77")));
        }

        [Fact]
        public void ConstructorAcceptsTheLoopbackAddress()
        {
            InterfaceBoundProxyServerConnectionManager manager = new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback);

            Assert.Equal(IPAddress.Loopback, manager.BindAddress);
        }
    }
}
