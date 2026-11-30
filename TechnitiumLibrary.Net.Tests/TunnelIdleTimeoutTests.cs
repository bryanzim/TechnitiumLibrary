using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TunnelIdleTimeoutTests
    {
        [Fact]
        public async Task WatchdogCancelsAfterTheIdlePeriodAndTouchDefersIt()
        {
            using (IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromMilliseconds(300)))
            {
                for (int i = 0; i < 4; i++)
                {
                    await Task.Delay(150);
                    watchdog.Touch();
                    Assert.False(watchdog.IsIdle);
                }

                await WaitUntilAsync(() => watchdog.IsIdle);
            }

            Assert.Throws<ArgumentOutOfRangeException>(() => new IdleWatchdog(TimeSpan.Zero));
        }

        [Fact]
        public async Task AnIdleTcpTunnelIsClosed()
        {
            (Socket remote, Socket peer, TunnelProxy tunnel) = await OpenTcpTunnelAsync(TimeSpan.FromMilliseconds(300));

            using (remote)
            using (peer)
            using (tunnel)
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                await client.ConnectAsync(tunnel.TunnelEndPoint);

                await WaitUntilAsync(() => tunnel.IsBroken);

                // The client side observes the close.
                client.ReceiveTimeout = 2000;
                int read = 0;
                try
                {
                    read = client.Receive(new byte[1]);
                }
                catch (SocketException)
                { }

                Assert.Equal(0, read);
            }
        }

        [Fact]
        public async Task TrafficInEitherDirectionKeepsATcpTunnelOpen()
        {
            (Socket remote, Socket peer, TunnelProxy tunnel) = await OpenTcpTunnelAsync(TimeSpan.FromMilliseconds(500));

            using (remote)
            using (peer)
            using (tunnel)
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                await client.ConnectAsync(tunnel.TunnelEndPoint);

                byte[] buffer = new byte[1];

                // Alternate directions every 200 ms for about 1.2 s, well past the 500 ms idle period.
                for (int i = 0; i < 6; i++)
                {
                    await Task.Delay(200);

                    if ((i % 2) == 0)
                    {
                        await client.SendAsync(new byte[] { 1 });
                        using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                            Assert.Equal(1, await peer.ReceiveAsync(buffer, SocketFlags.None, timeout.Token));
                    }
                    else
                    {
                        await peer.SendAsync(new byte[] { 2 });
                        using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                            Assert.Equal(1, await client.ReceiveAsync(buffer, SocketFlags.None, timeout.Token));
                    }

                    Assert.False(tunnel.IsBroken);
                }

                await WaitUntilAsync(() => tunnel.IsBroken);
            }
        }

        [Fact]
        public async Task AnIdleUdpTunnelIsClosed()
        {
            using (Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, remote.LocalEndPoint, TimeSpan.FromMilliseconds(300)))
                {
                    Assert.False(tunnel.IsBroken);
                    await WaitUntilAsync(() => tunnel.IsBroken);
                }
            }
        }

        [Fact]
        public async Task ForwardedDatagramsKeepAUdpTunnelOpenButDroppedOnesDoNot()
        {
            using (Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            using (Socket attacker = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                attacker.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                using (UdpTunnelProxy tunnel = new UdpTunnelProxy(remote, peer.LocalEndPoint, TimeSpan.FromMilliseconds(600)))
                {
                    byte[] buffer = new byte[16];

                    for (int i = 0; i < 4; i++)
                    {
                        await Task.Delay(250);
                        await client.SendToAsync(new byte[] { 1 }, SocketFlags.None, tunnel.TunnelEndPoint);

                        using (CancellationTokenSource timeout = new CancellationTokenSource(2000))
                            await peer.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);

                        Assert.False(tunnel.IsBroken);
                    }

                    // Datagrams from a stranger are dropped and must not extend the session.
                    for (int i = 0; i < 6 && !tunnel.IsBroken; i++)
                    {
                        await attacker.SendToAsync(new byte[] { 7 }, SocketFlags.None, remote.LocalEndPoint);
                        await Task.Delay(200);
                    }

                    await WaitUntilAsync(() => tunnel.IsBroken);
                }
            }
        }

        static async Task<(Socket Remote, Socket Peer, TunnelProxy Tunnel)> OpenTcpTunnelAsync(TimeSpan idleTimeout)
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<Socket> accepted = listener.AcceptSocketAsync();

                Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await remote.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
                Socket peer = await accepted;

                TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false, idleTimeout: idleTimeout);
                return (remote, peer, tunnel);
            }
        }

        static async Task WaitUntilAsync(Func<bool> condition)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (!condition())
            {
                Assert.True(DateTime.UtcNow < deadline, "Condition was not met in time.");
                await Task.Delay(25);
            }
        }
    }
}
