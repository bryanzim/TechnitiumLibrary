using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TunnelProxyStreamDisposalTests
    {
        sealed class TrackingStream : MemoryStream
        {
            public bool Disposed;

            protected override void Dispose(bool disposing)
            {
                Disposed = true;
                base.Dispose(disposing);
            }
        }

        sealed class ThrowingStream : MemoryStream
        {
            protected override void Dispose(bool disposing)
            {
                throw new InvalidOperationException("dispose failed");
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
        public async Task StreamsAdoptedBeforeDisposeAreDisposedByDispose()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();
            TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

            using (peer)
            {
                TrackingStream remoteStream = new TrackingStream();
                TrackingStream tunnelStream = new TrackingStream();

                Assert.True(tunnel.AdoptRemoteStream(remoteStream));
                Assert.True(tunnel.AdoptTunnelStream(tunnelStream));
                Assert.False(remoteStream.Disposed);
                Assert.False(tunnelStream.Disposed);

                tunnel.Dispose();

                Assert.True(remoteStream.Disposed);
                Assert.True(tunnelStream.Disposed);
            }
        }

        [Fact]
        public async Task StreamsAdoptedAfterDisposeAreDisposedImmediately()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();
            TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

            using (peer)
            {
                tunnel.Dispose();

                TrackingStream remoteStream = new TrackingStream();
                TrackingStream tunnelStream = new TrackingStream();

                Assert.False(tunnel.AdoptRemoteStream(remoteStream));
                Assert.False(tunnel.AdoptTunnelStream(tunnelStream));

                Assert.True(remoteStream.Disposed);
                Assert.True(tunnelStream.Disposed);
            }
        }

        [Fact]
        public async Task AStreamThatThrowsOnDisposeDoesNotStopTheRestOfDispose()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();
            TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

            using (peer)
            {
                TrackingStream tunnelStream = new TrackingStream();

                tunnel.AdoptRemoteStream(new ThrowingStream());
                tunnel.AdoptTunnelStream(tunnelStream);

                tunnel.Dispose();

                Assert.True(tunnelStream.Disposed);
                Assert.True(tunnel.IsBroken);
            }
        }

        [Fact]
        public async Task ATlsHandshakeFailureTearsTheTunnelDownAndClosesTheClientSide()
        {
            (Socket remote, Socket peer) = await ConnectedPairAsync();

            using (peer)
            using (TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, enableSsl: true, ignoreCertificateErrors: false, sslTargetHost: "example.invalid"))
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                await client.ConnectAsync(tunnel.TunnelEndPoint);

                //the peer is not a TLS server: reply with garbage so authentication fails
                byte[] hello = new byte[4096];
                using (CancellationTokenSource timeout = new CancellationTokenSource(10000))
                {
                    await peer.ReceiveAsync(hello, SocketFlags.None, timeout.Token);
                    await peer.SendAsync(new byte[] { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28 }, SocketFlags.None, timeout.Token);

                    while (!tunnel.IsBroken && !timeout.IsCancellationRequested)
                        await Task.Delay(20);

                    Assert.True(tunnel.IsBroken);

                    //the accepted tunnel socket is closed along with the failed TLS stream
                    byte[] buffer = new byte[16];
                    int read;
                    try
                    {
                        read = await client.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                    }
                    catch (SocketException)
                    {
                        read = 0;
                    }

                    Assert.Equal(0, read);
                }
            }
        }
    }
}
