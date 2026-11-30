using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyKeepAliveReuseTests
    {
        static readonly EndPoint Origin = new IPEndPoint(IPAddress.Parse("192.0.2.10"), 80);

        [Fact]
        public void SameUserSameDestinationReusesUpstream()
        {
            Assert.True(HttpProxyServer.CanReuseUpstream(Origin, "alice", new IPEndPoint(IPAddress.Parse("192.0.2.10"), 80), "alice", true));
        }

        [Fact]
        public void DifferentUserDoesNotReuseUpstream()
        {
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "bob", Origin, "alice", true));
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, null, Origin, "alice", true));
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "alice", Origin, null, true));
        }

        [Fact]
        public void UsernameComparisonIsCaseSensitive()
        {
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "Alice", Origin, "alice", true));
        }

        [Fact]
        public void AnonymousRequestsStillReuseUpstream()
        {
            Assert.True(HttpProxyServer.CanReuseUpstream(Origin, null, Origin, null, true));
        }

        [Fact]
        public void DifferentDestinationOrDisconnectedUpstreamDoesNotReuse()
        {
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "alice", new IPEndPoint(IPAddress.Parse("192.0.2.11"), 80), "alice", true));
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "alice", null, null, true));
            Assert.False(HttpProxyServer.CanReuseUpstream(Origin, "alice", Origin, "alice", false));
        }
    }
}
