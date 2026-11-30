using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpTunnelProxyCtorFailureTests
    {
        sealed class ThrowingEndPoint : EndPoint
        {
            public override AddressFamily AddressFamily
            { get { throw new InvalidOperationException("endpoint failure"); } }
        }

        sealed class TrackingHandler : IProxyServerUdpAssociateHandler
        {
            public int DisposeCount;

            public Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                return Task.FromResult(buffer.Count);
            }

            public Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
            {
                return Task.Delay(Timeout.Infinite, cancellationToken).ContinueWith<SocketReceiveFromResult>(t => throw new OperationCanceledException(cancellationToken));
            }

            public void Dispose()
            {
                Interlocked.Increment(ref DisposeCount);
            }
        }

        [Fact]
        public void HandlerIsDisposedWhenTheTunnelSocketCannotBeOpened()
        {
            TrackingHandler handler = new TrackingHandler();

            Assert.Throws<InvalidOperationException>(() => new UdpTunnelProxy(handler, new ThrowingEndPoint()));

            Assert.Equal(1, handler.DisposeCount);
        }

        [Fact]
        public void HandlerIsDisposedWhenTheIdleTimeoutIsInvalid()
        {
            TrackingHandler handler = new TrackingHandler();

            Assert.Throws<ArgumentOutOfRangeException>(() => new UdpTunnelProxy(handler, new IPEndPoint(IPAddress.Loopback, 53), TimeSpan.Zero));

            Assert.Equal(1, handler.DisposeCount);
        }

        [Fact]
        public void RemoteSocketIsDisposedWhenTheTunnelSocketCannotBeOpened()
        {
            Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));

            Assert.Throws<InvalidOperationException>(() => new UdpTunnelProxy(remote, new ThrowingEndPoint()));

            Assert.ThrowsAny<ObjectDisposedException>(() => remote.Send(new byte[1]));
        }

        [Fact]
        public void ASuccessfulConstructionDoesNotDisposeTheHandler()
        {
            TrackingHandler handler = new TrackingHandler();

            using (UdpTunnelProxy tunnel = new UdpTunnelProxy(handler, new IPEndPoint(IPAddress.Loopback, 53)))
            {
                Assert.Equal(0, handler.DisposeCount);
                Assert.False(tunnel.IsBroken);
            }

            Assert.Equal(1, handler.DisposeCount);
        }
    }
}
