using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TunnelProxyAcceptPeerTests
    {
        [Fact]
        public void OnlyALoopbackPeerOfTheTunnelFamilyIsExpected()
        {
            Func<IPEndPoint, bool?> previous = TunnelProxy.PeerOwnedByCurrentProcess;
            try
            {
                TunnelProxy.PeerOwnedByCurrentProcess = static _ => null;

                // Windows fails closed when ownership stays unknown; non-Windows has no owner-PID API and still accepts.
                bool expectUnknownLoopback = !OperatingSystem.IsWindows();
                Assert.Equal(expectUnknownLoopback, TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.Loopback, 5000), AddressFamily.InterNetwork));
                Assert.Equal(expectUnknownLoopback, TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.Parse("127.8.9.10"), 5000), AddressFamily.InterNetwork));
                Assert.Equal(expectUnknownLoopback, TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.IPv6Loopback, 5000), AddressFamily.InterNetworkV6));

                Assert.False(TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 5000), AddressFamily.InterNetwork));
                Assert.False(TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.Parse("2001:db8::1"), 5000), AddressFamily.InterNetworkV6));

                //same-family requirement
                Assert.False(TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.IPv6Loopback, 5000), AddressFamily.InterNetwork));
                Assert.False(TunnelProxy.IsExpectedTunnelPeer(new IPEndPoint(IPAddress.Loopback, 5000), AddressFamily.InterNetworkV6));

                Assert.False(TunnelProxy.IsExpectedTunnelPeer(null, AddressFamily.InterNetwork));
                Assert.False(TunnelProxy.IsExpectedTunnelPeer(new DomainEndPoint("localhost", 5000), AddressFamily.InterNetwork));
            }
            finally
            {
                TunnelProxy.PeerOwnedByCurrentProcess = previous;
            }
        }

        [Fact]
        public async Task ALoopbackPeerNotOwnedByThisProcessIsRefused()
        {
            Func<IPEndPoint, bool?> previous = TunnelProxy.PeerOwnedByCurrentProcess;
            try
            {
                TunnelProxy.PeerOwnedByCurrentProcess = static _ => false;
                Assert.False(await TunnelProxy.IsExpectedTunnelPeerAsync(new IPEndPoint(IPAddress.Loopback, 5000), AddressFamily.InterNetwork, default));
            }
            finally
            {
                TunnelProxy.PeerOwnedByCurrentProcess = previous;
            }
        }

        [Fact]
        public async Task ALoopbackPeerOwnedByThisProcessIsAccepted()
        {
            Func<IPEndPoint, bool?> previous = TunnelProxy.PeerOwnedByCurrentProcess;
            try
            {
                TunnelProxy.PeerOwnedByCurrentProcess = static _ => true;
                Assert.True(await TunnelProxy.IsExpectedTunnelPeerAsync(new IPEndPoint(IPAddress.Loopback, 5000), AddressFamily.InterNetwork, default));
            }
            finally
            {
                TunnelProxy.PeerOwnedByCurrentProcess = previous;
            }
        }

        static async Task<(Socket Remote, Socket Peer)> ConnectedPairAsync()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<Socket> accepted = listener.AcceptSocketAsync();

                Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await remote.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);

                return (remote, await accepted);
            }
        }

        [Fact]
        public async Task ASocketAcceptedAfterDisposeIsReleased()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();
            TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

            using (peer)
            {
                tunnel.Dispose(); //Dispose wins the race against the accept completing

                (Socket late, Socket lateServer) = await ConnectedPairAsync();
                using (lateServer)
                {
                    Assert.False(tunnel.AdoptTunnelSocket(late));

                    Assert.ThrowsAny<ObjectDisposedException>(() => late.Send(new byte[1]));
                }
            }
        }

        [Fact]
        public async Task ASocketAcceptedBeforeDisposeIsKeptAndThenReleasedByDispose()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();
            TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

            using (peer)
            {
                (Socket accepted, Socket acceptedServer) = await ConnectedPairAsync();
                using (acceptedServer)
                {
                    Assert.True(tunnel.AdoptTunnelSocket(accepted));
                    accepted.Send(new byte[1]); //still usable

                    tunnel.Dispose();

                    Assert.ThrowsAny<ObjectDisposedException>(() => accepted.Send(new byte[1]));
                }
            }
        }

        [Fact]
        public async Task ALoopbackClientStillGetsTheTunnel()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();

            using (remote)
            using (peer)
            using (TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false))
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                await client.ConnectAsync(tunnel.TunnelEndPoint);
                await client.SendAsync(new byte[] { 42 });

                byte[] buffer = new byte[4];
                using (System.Threading.CancellationTokenSource timeout = new System.Threading.CancellationTokenSource(5000))
                {
                    int read = await peer.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                    Assert.Equal(1, read);
                    Assert.Equal(42, buffer[0]);
                }

                Assert.False(tunnel.IsBroken);
            }
        }
    }
}
