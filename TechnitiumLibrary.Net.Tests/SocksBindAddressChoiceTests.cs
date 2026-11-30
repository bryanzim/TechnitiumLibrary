using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksBindAddressChoiceTests
    {
        [Fact]
        public void MappedPreferredAddressIsMappedBackForAnIPv4Bind()
        {
            IPAddress chosen = DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Parse("::ffff:192.0.2.10"), AddressFamily.InterNetwork);

            Assert.Equal(AddressFamily.InterNetwork, chosen.AddressFamily);
            Assert.Equal(IPAddress.Parse("192.0.2.10"), chosen);
        }

        [Fact]
        public void MappedLoopbackIsMappedBackForAnIPv4Bind()
        {
            Assert.Equal(IPAddress.Loopback, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Parse("::ffff:127.0.0.1"), AddressFamily.InterNetwork));
        }

        [Fact]
        public void MappedUnspecifiedAddressFallsBackToTheIPv4Wildcard()
        {
            Assert.Equal(IPAddress.Any, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Parse("::ffff:0.0.0.0"), AddressFamily.InterNetwork));
        }

        [Fact]
        public void NativeIPv4PreferredAddressIsKept()
        {
            IPAddress preferred = IPAddress.Parse("192.0.2.10");

            Assert.Equal(preferred, DefaultProxyServerConnectionManager.ChooseBindAddress(preferred, AddressFamily.InterNetwork));
        }

        [Fact]
        public void NativeIPv6PreferredAddressIsKeptForAnIPv6Bind()
        {
            IPAddress preferred = IPAddress.Parse("2001:db8::10");

            Assert.Equal(preferred, DefaultProxyServerConnectionManager.ChooseBindAddress(preferred, AddressFamily.InterNetworkV6));
        }

        [Fact]
        public void MappedAddressIsNotChangedForAnIPv6Bind()
        {
            IPAddress mapped = IPAddress.Parse("::ffff:192.0.2.10");

            Assert.Equal(mapped, DefaultProxyServerConnectionManager.ChooseBindAddress(mapped, AddressFamily.InterNetworkV6));
        }

        [Fact]
        public void MismatchedFamilyAndMissingOrUnspecifiedAddressFallBackToTheWildcard()
        {
            Assert.Equal(IPAddress.Any, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Parse("2001:db8::10"), AddressFamily.InterNetwork));
            Assert.Equal(IPAddress.IPv6Any, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Parse("192.0.2.10"), AddressFamily.InterNetworkV6));
            Assert.Equal(IPAddress.Any, DefaultProxyServerConnectionManager.ChooseBindAddress(null, AddressFamily.InterNetwork));
            Assert.Equal(IPAddress.Any, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.Any, AddressFamily.InterNetwork));
            Assert.Equal(IPAddress.IPv6Any, DefaultProxyServerConnectionManager.ChooseBindAddress(IPAddress.IPv6Any, AddressFamily.InterNetworkV6));
            Assert.Equal(IPAddress.IPv6Any, DefaultProxyServerConnectionManager.ChooseBindAddress(null, AddressFamily.InterNetworkV6));
        }
    }
}
