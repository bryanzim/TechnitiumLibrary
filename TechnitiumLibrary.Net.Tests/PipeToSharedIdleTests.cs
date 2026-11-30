using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class PipeToSharedIdleTests
    {
        static readonly TimeSpan Idle = TimeSpan.FromMilliseconds(700);

        [Fact]
        public async Task TrafficInOneDirectionKeepsTheWholePipeAlive()
        {
            using (SocketPair a = await SocketPair.CreateAsync())
            using (SocketPair b = await SocketPair.CreateAsync())
            {
                Task pipe = a.Server.PipeToAsync(b.Server, 4096, Idle);

                //only A -> B carries data; B -> A stays silent for much longer than the idle period
                byte[] one = new byte[] { 7 };
                byte[] received = new byte[1];

                for (int i = 0; i < 15; i++)
                {
                    await a.Client.SendAsync(one, SocketFlags.None);
                    Assert.Equal(1, await b.Client.ReceiveAsync(received, SocketFlags.None));
                    await Task.Delay(100);

                    Assert.False(pipe.IsCompleted, "pipe timed out although one direction was active (iteration " + i + ")");
                }

                //the silent direction still works after > idle period of one-way traffic
                await b.Client.SendAsync(new byte[] { 9 }, SocketFlags.None);
                Assert.Equal(1, await a.Client.ReceiveAsync(received, SocketFlags.None));
                Assert.Equal(9, received[0]);

                await Assert.ThrowsAsync<TimeoutException>(() => WithTimeout(pipe));
            }
        }

        [Fact]
        public async Task IdleTimeoutDisposesBothSocketsInsteadOfHalfClosing()
        {
            using (SocketPair a = await SocketPair.CreateAsync())
            using (SocketPair b = await SocketPair.CreateAsync())
            {
                Task pipe = a.Server.PipeToAsync(b.Server, 4096, TimeSpan.FromMilliseconds(300));

                await Assert.ThrowsAsync<TimeoutException>(() => WithTimeout(pipe));

                //both pipe-owned sockets were torn down (a half-close would leave them open)
                Assert.Throws<ObjectDisposedException>(() => a.Server.RemoteEndPoint);
                Assert.Throws<ObjectDisposedException>(() => b.Server.RemoteEndPoint);
            }
        }

        [Fact]
        public async Task CleanEofStillHalfClosesAndKeepsTheOtherDirectionOpen()
        {
            using (SocketPair a = await SocketPair.CreateAsync())
            using (SocketPair b = await SocketPair.CreateAsync())
            {
                Task pipe = a.Server.PipeToAsync(b.Server, 4096, TimeSpan.FromSeconds(30));
                byte[] buffer = new byte[16];

                a.Client.Shutdown(SocketShutdown.Send); //clean EOF on A -> B

                Assert.Equal(0, await b.Client.ReceiveAsync(buffer, SocketFlags.None)); //B sees EOF
                Assert.False(pipe.IsCompleted);
                Assert.NotNull(a.Server.RemoteEndPoint); //not disposed

                //reverse direction is still usable after the half-close
                await b.Client.SendAsync(new byte[] { 1, 2, 3 }, SocketFlags.None);
                Assert.Equal(3, await a.Client.ReceiveAsync(buffer, SocketFlags.None));

                b.Client.Shutdown(SocketShutdown.Send); //clean EOF on B -> A
                Assert.Equal(0, await a.Client.ReceiveAsync(buffer, SocketFlags.None));

                await WithTimeout(pipe); //completes without an exception
            }
        }

        [Fact]
        public async Task PipeWithoutIdleTimeoutStillCopiesBothWays()
        {
            using (SocketPair a = await SocketPair.CreateAsync())
            using (SocketPair b = await SocketPair.CreateAsync())
            {
                Task pipe = a.Server.PipeToAsync(b.Server);
                byte[] buffer = new byte[16];

                await a.Client.SendAsync(new byte[] { 5, 6 }, SocketFlags.None);
                Assert.Equal(2, await b.Client.ReceiveAsync(buffer, SocketFlags.None));
                await b.Client.SendAsync(new byte[] { 8 }, SocketFlags.None);
                Assert.Equal(1, await a.Client.ReceiveAsync(buffer, SocketFlags.None));

                a.Client.Shutdown(SocketShutdown.Send);
                b.Client.Shutdown(SocketShutdown.Send);

                await WithTimeout(pipe);
            }
        }

        static async Task WithTimeout(Task task)
        {
            Task finished = await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(10)));
            Assert.Same(task, finished);
            await task;
        }

        sealed class SocketPair : IDisposable
        {
            public Socket Client { get; private set; }
            public Socket Server { get; private set; }

            public static async Task<SocketPair> CreateAsync()
            {
                using (Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    listener.Listen(1);

                    Task<Socket> accept = listener.AcceptAsync();
                    Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    await client.ConnectAsync(listener.LocalEndPoint);

                    return new SocketPair { Client = client, Server = await accept };
                }
            }

            public void Dispose()
            {
                Client.Dispose();
                Server.Dispose();
            }
        }
    }
}
