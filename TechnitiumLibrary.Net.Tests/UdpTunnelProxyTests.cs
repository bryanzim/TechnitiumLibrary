using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpTunnelProxyTests
    {
        [Fact]
        public void TheTunnelFamilyFollowsAnIpv6Remote()
        {
            Assert.Equal(AddressFamily.InterNetworkV6, UdpTunnelProxy.TunnelFamily(new IPEndPoint(IPAddress.IPv6Loopback, 53), null));
            Assert.Equal(AddressFamily.InterNetwork, UdpTunnelProxy.TunnelFamily(new IPEndPoint(IPAddress.Loopback, 53), null));
            Assert.Equal(AddressFamily.InterNetwork, UdpTunnelProxy.TunnelFamily(new DomainEndPoint("example.com", 53), null));

            IPEndPoint expected = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 53);
            Assert.True(UdpTunnelProxy.IsExpectedRemote(expected, new IPEndPoint(IPAddress.Parse("203.0.113.5"), 53)));
            Assert.False(UdpTunnelProxy.IsExpectedRemote(expected, new IPEndPoint(IPAddress.Parse("203.0.113.6"), 53)));
            Assert.False(UdpTunnelProxy.IsExpectedRemote(expected, new IPEndPoint(IPAddress.Parse("203.0.113.5"), 54)));
            Assert.False(UdpTunnelProxy.IsExpectedRemote(expected, null));

            DomainEndPoint domain = new DomainEndPoint("dns.example", 853);
            Assert.False(UdpTunnelProxy.IsExpectedRemote(domain, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853)));

            IPEndPoint? pinned = null;
            Assert.True(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853)));
            Assert.False(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, new IPEndPoint(IPAddress.Parse("198.51.100.1"), 853)));
            Assert.True(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853)));
            Assert.False(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, new IPEndPoint(IPAddress.Parse("203.0.113.9"), 53)));
        }

        [Fact]
        public void AnIpv6DestinationOpensAnIpv6Tunnel()
        {
            using (Socket remote = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp))
            {
                remote.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));

                using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, remote.LocalEndPoint))
                {
                    Assert.Equal(AddressFamily.InterNetworkV6, tunnel.TunnelEndPoint.AddressFamily);
                    Assert.Equal(IPAddress.IPv6Loopback, tunnel.TunnelEndPoint.Address);
                }
            }
        }

        [Fact]
        public void DisposeClosesTheRemoteSocket()
        {
            Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));

            UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, remote.LocalEndPoint);
            tunnel.Dispose();

            Assert.ThrowsAny<ObjectDisposedException>(() => remote.Receive(new byte[1]));
            Assert.True(tunnel.IsBroken);
        }

        [Fact]
        public async Task DatagramsFromAnotherRemoteAreDropped()
        {
            using (Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket attacker = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                attacker.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                client.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, peer.LocalEndPoint))
                {
                    byte[] hello = new byte[] { 1, 2, 3 };
                    await client.SendToAsync(hello, SocketFlags.None, tunnel.TunnelEndPoint);

                    byte[] buffer = new byte[16];
                    using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                    {
                        SocketReceiveFromResult received = await peer.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                        Assert.Equal(hello.Length, received.ReceivedBytes);
                    }

                    await peer.SendToAsync(new byte[] { 9 }, SocketFlags.None, remote.LocalEndPoint);

                    using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                    {
                        SocketReceiveFromResult reply = await client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                        Assert.Equal(1, reply.ReceivedBytes);
                        Assert.Equal(9, buffer[0]);
                    }

                    await attacker.SendToAsync(new byte[] { 7 }, SocketFlags.None, remote.LocalEndPoint);

                    using (CancellationTokenSource timeout = new CancellationTokenSource(300))
                    {
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token).AsTask());
                    }
                }
            }
        }
    }
}
