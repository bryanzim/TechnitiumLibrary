using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JointIdleAndDisposeTests
    {
        sealed class TrackingStream : MemoryStream
        {
            public bool Closed;
            public bool ThrowOnDispose;

            protected override void Dispose(bool disposing)
            {
                Closed = true;
                base.Dispose(disposing);

                if (disposing && ThrowOnDispose)
                    throw new IOException("stream dispose failure");
            }
        }

        [Fact]
        public void AThrowingDisposingHandlerStillDisposesBothStreams()
        {
            TrackingStream s1 = new TrackingStream();
            TrackingStream s2 = new TrackingStream();
            Joint joint = new Joint(s1, s2);
            joint.Disposing += (s, e) => throw new InvalidOperationException("handler failure");

            Assert.Throws<InvalidOperationException>(() => joint.Dispose());

            Assert.True(s1.Closed);
            Assert.True(s2.Closed);

            //already disposed: a second call does nothing and does not re-run the handler
            joint.Dispose();
        }

        [Fact]
        public void AThrowingFirstStreamStillDisposesTheSecondStream()
        {
            TrackingStream s1 = new TrackingStream() { ThrowOnDispose = true };
            TrackingStream s2 = new TrackingStream();
            Joint joint = new Joint(s1, s2);

            Assert.Throws<IOException>(() => joint.Dispose());

            Assert.True(s2.Closed);
        }

        [Fact]
        public void TheDisposingEventStillFiresOnceForANormalDispose()
        {
            Joint joint = new Joint(new MemoryStream(), new MemoryStream());
            int fired = 0;
            joint.Disposing += (s, e) => fired++;

            joint.Dispose();
            joint.Dispose();

            Assert.Equal(1, fired);
        }

        [Fact]
        public void ANonPositiveIdleTimeoutIsRejected()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new Joint(new MemoryStream(), new MemoryStream(), TimeSpan.Zero));
            Assert.Throws<ArgumentOutOfRangeException>(() => new Joint(new MemoryStream(), new MemoryStream(), TimeSpan.FromSeconds(-1)));
        }

        [Fact]
        public void AnIdleJointIsDisposedAfterTheIdleTimeout()
        {
            Pipe a = new Pipe();
            Pipe b = new Pipe();
            Joint joint = new Joint(a.Stream2, b.Stream1, TimeSpan.FromMilliseconds(300));

            using (ManualResetEventSlim disposed = new ManualResetEventSlim(false))
            {
                joint.Disposing += (s, e) => disposed.Set();
                joint.Start();

                Assert.True(disposed.Wait(TimeSpan.FromSeconds(10)), "The idle joint was not disposed.");
            }
        }

        static async Task<(Socket Near, Socket Far)> ConnectedPairAsync()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<Socket> accepted = listener.AcceptSocketAsync();

                Socket near = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await near.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);

                Socket far = await accepted;
                far.NoDelay = true;
                return (near, far);
            }
        }

        [Fact]
        public async Task TrafficKeepsAJointOpenPastTheIdleTimeoutAndSilenceThenClosesIt()
        {
            //client A <-> [serverA ~joint~ serverB] <-> client B
            (Socket clientA, Socket serverA) = await ConnectedPairAsync();
            (Socket clientB, Socket serverB) = await ConnectedPairAsync();

            using (clientA)
            using (clientB)
            using (NetworkStream streamA = new NetworkStream(serverA, true))
            using (NetworkStream streamB = new NetworkStream(serverB, true))
            using (ManualResetEventSlim disposed = new ManualResetEventSlim(false))
            {
                Joint joint = new Joint(streamA, streamB, TimeSpan.FromMilliseconds(700));
                joint.Disposing += (s, e) => disposed.Set();
                joint.Start();

                byte[] buffer = new byte[1];
                using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
                {
                    for (int i = 0; i < 8; i++)
                    {
                        await Task.Delay(250); //8 x 250ms is well past the 700ms idle timeout
                        await clientA.SendAsync(new byte[] { (byte)i }, SocketFlags.None, timeout.Token);

                        Assert.Equal(1, await clientB.ReceiveAsync(buffer, SocketFlags.None, timeout.Token));
                        Assert.Equal(i, buffer[0]);
                        Assert.False(disposed.IsSet, "The joint closed while data was flowing.");
                    }
                }

                Assert.True(disposed.Wait(TimeSpan.FromSeconds(10)), "The joint stayed open after traffic stopped.");
            }
        }

        [Fact]
        public void AJointWithoutAnIdleTimeoutStaysOpen()
        {
            Pipe a = new Pipe();
            Pipe b = new Pipe();
            Joint joint = new Joint(a.Stream2, b.Stream1);

            using (ManualResetEventSlim disposed = new ManualResetEventSlim(false))
            {
                joint.Disposing += (s, e) => disposed.Set();
                joint.Start();

                Assert.False(disposed.Wait(TimeSpan.FromMilliseconds(500)));

                joint.Dispose();
                Assert.True(disposed.IsSet);
            }
        }
    }
}
