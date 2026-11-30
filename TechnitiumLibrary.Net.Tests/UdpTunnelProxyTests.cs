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
        public void ADomainPeerIsNotPinnedBeforeAnOutboundDatagram()
        {
            DomainEndPoint domain = new DomainEndPoint("dns.example", 853);
            IPEndPoint attacker = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 853);
            IPEndPoint server = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853);

            IPEndPoint? pinned = null;
            Assert.False(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, attacker, outboundSent: false));
            Assert.Null(pinned);

            Assert.True(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, server, outboundSent: true));
            Assert.Equal(server, pinned);
            Assert.False(UdpTunnelProxy.TryPinDomainRemotePeer(ref pinned, domain, attacker, outboundSent: true));
        }

        [Fact]
        public async Task AnUnsolicitedDatagramCannotPinADomainPeer()
        {
            DomainEndPoint domain = new DomainEndPoint("dns.example", 853);
            IPEndPoint attacker = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 853);
            IPEndPoint server = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 853);

            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                FakeUdpHandler handler = new FakeUdpHandler();

                using (UdpTunnelProxy tunnel = new UdpTunnelProxy(handler, domain))
                {
                    byte[] buffer = new byte[16];

                    // Arrives before anything was sent: must neither be delivered nor claim the pin.
                    handler.Inject(attacker, new byte[] { 7 });
                    using (CancellationTokenSource timeout = new CancellationTokenSource(300))
                    {
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token).AsTask());
                    }

                    await client.SendToAsync(new byte[] { 1 }, SocketFlags.None, tunnel.TunnelEndPoint);
                    await handler.WaitForSendAsync();

                    handler.Inject(server, new byte[] { 9 });
                    using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                    {
                        SocketReceiveFromResult reply = await client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                        Assert.Equal(1, reply.ReceivedBytes);
                        Assert.Equal(9, buffer[0]);
                    }

                    handler.Inject(attacker, new byte[] { 7 });
                    using (CancellationTokenSource timeout = new CancellationTokenSource(300))
                    {
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token).AsTask());
                    }
                }
            }
        }

        sealed class FakeUdpHandler : IProxyServerUdpAssociateHandler
        {
            readonly System.Threading.Channels.Channel<(EndPoint Remote, byte[] Data)> _incoming = System.Threading.Channels.Channel.CreateUnbounded<(EndPoint, byte[])>();
            readonly TaskCompletionSource<bool> _sent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            public void Inject(EndPoint remote, byte[] data)
            {
                _incoming.Writer.TryWrite((remote, data));
            }

            public Task WaitForSendAsync()
            {
                return _sent.Task.WaitAsync(TimeSpan.FromSeconds(5));
            }

            public Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                _sent.TrySetResult(true);
                return Task.FromResult(buffer.Count);
            }

            public async Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
            {
                (EndPoint remote, byte[] data) = await _incoming.Reader.ReadAsync(cancellationToken);
                Buffer.BlockCopy(data, 0, buffer.Array!, buffer.Offset, data.Length);
                return new SocketReceiveFromResult { ReceivedBytes = data.Length, RemoteEndPoint = remote };
            }

            public void Dispose()
            {
                _incoming.Writer.TryComplete();
            }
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
        public void WindowsUdpOwnershipRecognizesWildcardBoundSenders()
        {
            if (!OperatingSystem.IsWindows())
                return;

            using (Socket sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                // Auto-bind to 0.0.0.0:ephemeral; the peer is observed as 127.0.0.1:port.
                sender.SendTo(new byte[] { 1 }, new IPEndPoint(IPAddress.Loopback, 1));
                IPEndPoint local = (IPEndPoint)sender.LocalEndPoint!;
                IPEndPoint seenAsLoopback = new IPEndPoint(IPAddress.Loopback, local.Port);

                Assert.True(TunnelProxy.TryGetWindowsUdpPeerOwnedByCurrentProcess(seenAsLoopback));
            }
        }

        [Fact]
        public async Task ALoopbackPeerKnownNotOwnedIsNotPinned()
        {
            Func<IPEndPoint, bool?> previous = TunnelProxy.UdpPeerOwnedByCurrentProcess;
            try
            {
                TunnelProxy.UdpPeerOwnedByCurrentProcess = static _ => false;

                using (Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                using (Socket peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    client.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                    using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, peer.LocalEndPoint))
                    {
                        await client.SendToAsync(new byte[] { 1, 2, 3 }, SocketFlags.None, tunnel.TunnelEndPoint);

                        byte[] buffer = new byte[16];
                        using (CancellationTokenSource timeout = new CancellationTokenSource(300))
                        {
                            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => peer.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token).AsTask());
                        }
                    }
                }
            }
            finally
            {
                TunnelProxy.UdpPeerOwnedByCurrentProcess = previous;
            }
        }

        [Fact]
        public async Task AnUnknownWindowsOwnershipResultDoesNotPinImmediately()
        {
            if (!OperatingSystem.IsWindows())
                return;

            Func<IPEndPoint, bool?> previous = TunnelProxy.UdpPeerOwnedByCurrentProcess;
            try
            {
                TunnelProxy.UdpPeerOwnedByCurrentProcess = static _ => null;

                using (Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                using (Socket peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    client.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                    using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, peer.LocalEndPoint))
                    {
                        await client.SendToAsync(new byte[] { 1, 2, 3 }, SocketFlags.None, tunnel.TunnelEndPoint);

                        byte[] buffer = new byte[16];
                        using (CancellationTokenSource timeout = new CancellationTokenSource(300))
                        {
                            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => peer.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token).AsTask());
                        }
                    }
                }
            }
            finally
            {
                TunnelProxy.UdpPeerOwnedByCurrentProcess = previous;
            }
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
