using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetworkAddressScopeTests
    {
        [Fact]
        public void Slash128ContainsIgnoresIpv6ScopeId()
        {
            NetworkAddress network = new NetworkAddress(IPAddress.Parse("fe80::1"), 128);

            Assert.True(network.Contains(IPAddress.Parse("fe80::1%5")));
            Assert.False(network.Contains(IPAddress.Parse("fe80::2%5")));
        }

        [Fact]
        public void MappedIpv6EntriesAreStoredAsIpv4()
        {
            NetworkAddress network = new NetworkAddress(IPAddress.Parse("::ffff:10.0.0.5"), 128);

            Assert.Equal(AddressFamily.InterNetwork, network.Address.AddressFamily);
            Assert.True(network.Contains(IPAddress.Parse("10.0.0.5")));
            Assert.True(NetworkAccessControl.IsAddressAllowed(IPAddress.Parse("::ffff:10.0.0.5"),
                [new NetworkAccessControl(network, deny: true)]) == false);
        }
    }
}
