using System;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;
// HttpProxyServer.ForwardBodyIdleTimeoutMilliseconds is asserted with the accept-loop backoff.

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

        [Fact]
        public void AcceptLoopUsesABackoffDelay()
        {
            Assert.True(SocksProxyServer.AcceptLoopBackoffMilliseconds > 0);
            Assert.Equal(120000, HttpProxyServer.ForwardBodyIdleTimeoutMilliseconds);
        }
    }
}
