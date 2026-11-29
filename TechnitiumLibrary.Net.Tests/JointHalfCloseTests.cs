using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JointHalfCloseTests
    {
        [Fact]
        public async Task AFinishedDirectionDeliversEof()
        {
            using (Socket listenerA = BoundListener())
            using (Socket listenerB = BoundListener())
            using (Socket clientA = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            using (Socket clientB = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                Task<Socket> acceptA = listenerA.AcceptAsync();
                Task<Socket> acceptB = listenerB.AcceptAsync();
                await clientA.ConnectAsync(listenerA.LocalEndPoint);
                await clientB.ConnectAsync(listenerB.LocalEndPoint);

                using (Socket serverA = await acceptA)
                using (Socket serverB = await acceptB)
                using (NetworkStream streamA = new NetworkStream(serverA, false))
                using (NetworkStream streamB = new NetworkStream(serverB, false))
                {
                    clientA.NoDelay = true;
                    clientB.NoDelay = true;
                    serverA.NoDelay = true;
                    serverB.NoDelay = true;

                    TaskCompletionSource<bool> disposed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    Joint joint = new Joint(streamA, streamB);
                    joint.Disposing += (sender, args) => disposed.TrySetResult(true);
                    joint.Start();

                    await clientA.SendAsync(new byte[] { 9 }, SocketFlags.None);
                    clientA.Shutdown(SocketShutdown.Send);

                    byte[] buffer = new byte[8];
                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                    {
                        int first = await clientB.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                        Assert.Equal(1, first);
                        Assert.Equal(9, buffer[0]);

                        int eof = await clientB.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                        Assert.Equal(0, eof);
                        Assert.False(disposed.Task.IsCompleted);

                        await clientB.SendAsync(new byte[] { 4, 5 }, SocketFlags.None);
                        int reverse = 0;
                        while (reverse < 2)
                        {
                            int read = await clientA.ReceiveAsync(buffer.AsMemory(reverse, 2 - reverse), SocketFlags.None, timeout.Token);
                            Assert.NotEqual(0, read);
                            reverse += read;
                        }

                        Assert.Equal(4, buffer[0]);
                        Assert.Equal(5, buffer[1]);
                        Assert.False(disposed.Task.IsCompleted);

                        clientB.Shutdown(SocketShutdown.Send);
                        Task finished = await Task.WhenAny(disposed.Task, Task.Delay(TimeSpan.FromSeconds(5), timeout.Token));
                        Assert.Same(disposed.Task, finished);
                    }
                }
            }
        }

        static Socket BoundListener()
        {
            Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);
            return listener;
        }
    }
}
