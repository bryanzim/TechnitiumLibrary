using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Pins the behavior the InterfaceBoundProxyServerConnectionManager documentation relies on: an IP literal destination is used as-is and is never resolved.
    public sealed class InterfaceBoundLiteralDestinationTests
    {
        [Fact]
        public async Task AnIpLiteralOfAnotherFamilyIsRefusedWithoutResolution()
        {
            InterfaceBoundProxyServerConnectionManager manager = new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback);

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => manager.ConnectAsync(new IPEndPoint(IPAddress.IPv6Loopback, 80)));

            Assert.Equal(SocketError.NetworkUnreachable, ex.SocketErrorCode);
        }

        [Fact]
        public void TheBindAddressIsTheConfiguredAddress()
        {
            Assert.Equal(IPAddress.Loopback, new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback).BindAddress);
        }
    }
}
