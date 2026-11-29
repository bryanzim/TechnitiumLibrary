using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class MappedAddressAclTests
    {
        [Fact]
        public void ContainsMatchesIpv4MappedPeers()
        {
            NetworkAddress network = NetworkAddress.Parse("10.0.0.0/8");
            Assert.True(network.Contains(IPAddress.Parse("::ffff:10.0.0.1")));
            Assert.False(network.Contains(IPAddress.Parse("::ffff:11.0.0.1")));
        }

        [Fact]
        public void NetworkMapTryGetValueAcceptsMappedPeers()
        {
            NetworkMap<string> map = new NetworkMap<string>(AddressFamily.InterNetwork);
            map.Add(NetworkAddress.Parse("10.0.0.0/8"), "private");
            Assert.True(map.TryGetValue(IPAddress.Parse("::ffff:10.1.2.3"), out string value));
            Assert.Equal("private", value);
        }
    }
}
