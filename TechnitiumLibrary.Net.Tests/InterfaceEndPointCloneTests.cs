using System.Net;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class InterfaceEndPointCloneTests
    {
        [Fact]
        public void ConstructorDoesNotMutateSharedIpv6Loopback()
        {
            long before = IPAddress.IPv6Loopback.ScopeId;
            _ = new InterfaceEndPoint(IPAddress.IPv6Loopback, 53, "3");
            Assert.Equal(before, IPAddress.IPv6Loopback.ScopeId);
            Assert.Equal(0, IPAddress.IPv6Loopback.ScopeId);
        }

        [Fact]
        public void SetterDoesNotMutateCallerAddress()
        {
            IPAddress address = IPAddress.Parse("fe80::1");
            InterfaceEndPoint ep = new InterfaceEndPoint(address, 53);
            ep.InterfaceName = "5";
            Assert.Equal(0, address.ScopeId);
            Assert.Equal(5, ep.Address.ScopeId);
        }
    }
}
