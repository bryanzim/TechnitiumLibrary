using System;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyAcceptLoopTests
    {
        [Fact]
        public void ASocketAcceptErrorKeepsTheAcceptLoopAlive()
        {
            Assert.True(SocksProxyServer.ShouldContinueAcceptLoop(new SocketException(), false));
        }

        [Fact]
        public void DisposalStopsTheAcceptLoop()
        {
            Assert.False(SocksProxyServer.ShouldContinueAcceptLoop(new SocketException(), true));
            Assert.False(SocksProxyServer.ShouldContinueAcceptLoop(new ObjectDisposedException("listener"), false));
        }
    }
}
