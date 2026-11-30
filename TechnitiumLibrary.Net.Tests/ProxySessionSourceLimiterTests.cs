using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxySessionSourceLimiterTests
    {
        [Fact]
        public void TheDefaultCapIsSixtyFour()
        {
            Assert.Equal(64, ProxySessionSourceLimiter.DefaultMaxSessionsPerSource);
            Assert.Equal(64, new ProxySessionSourceLimiter().MaxSessionsPerSource);

            using HttpProxyServer http = new HttpProxyServer();
            using SocksProxyServer socks = new SocksProxyServer();
            using TransparentProxyServer transparent = new TransparentProxyServer(new IPEndPoint(IPAddress.Loopback, 0), method: TransparentProxyServerMethod.Tunnel);

            Assert.Equal(64, http.MaxSessionsPerSource);
            Assert.Equal(64, socks.MaxSessionsPerSource);
            Assert.Equal(64, transparent.MaxSessionsPerSource);
        }

        [Fact]
        public void ASourceCannotExceedTheCapButOthersCan()
        {
            ProxySessionSourceLimiter limiter = new ProxySessionSourceLimiter { MaxSessionsPerSource = 2 };
            IPAddress a = IPAddress.Parse("203.0.113.1");
            IPAddress b = IPAddress.Parse("203.0.113.2");

            Assert.True(limiter.TryAcquire(a));
            Assert.True(limiter.TryAcquire(a));
            Assert.False(limiter.TryAcquire(a));
            Assert.Equal(2, limiter.GetCount(a));

            Assert.True(limiter.TryAcquire(b));
        }

        [Fact]
        public void ReleasingFreesASlot()
        {
            ProxySessionSourceLimiter limiter = new ProxySessionSourceLimiter { MaxSessionsPerSource = 1 };
            IPAddress a = IPAddress.Parse("203.0.113.1");

            Assert.True(limiter.TryAcquire(a));
            Assert.False(limiter.TryAcquire(a));

            limiter.Release(a);
            Assert.Equal(0, limiter.GetCount(a));
            Assert.True(limiter.TryAcquire(a));

            // releasing more than was acquired never goes negative
            limiter.Release(a);
            limiter.Release(a);
            Assert.Equal(0, limiter.GetCount(a));
            Assert.True(limiter.TryAcquire(a));
        }

        [Fact]
        public void MappedIpv4AndIpv6SubnetsShareASlotBudget()
        {
            ProxySessionSourceLimiter limiter = new ProxySessionSourceLimiter { MaxSessionsPerSource = 1 };

            Assert.True(limiter.TryAcquire(IPAddress.Parse("203.0.113.9")));
            Assert.False(limiter.TryAcquire(IPAddress.Parse("::ffff:203.0.113.9")));

            Assert.True(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:2::1")));
            Assert.False(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:2:ffff::7")));
            Assert.True(limiter.TryAcquire(IPAddress.Parse("2001:db8:1:3::1")));
        }

        [Fact]
        public void TheCapMustBePositive()
        {
            ProxySessionSourceLimiter limiter = new ProxySessionSourceLimiter();

            Assert.Throws<ArgumentOutOfRangeException>(() => limiter.MaxSessionsPerSource = 0);
            Assert.Throws<ArgumentOutOfRangeException>(() => limiter.MaxSessionsPerSource = -1);

            using HttpProxyServer http = new HttpProxyServer();
            Assert.Throws<ArgumentOutOfRangeException>(() => http.MaxSessionsPerSource = 0);
        }

        [Fact]
        public void ConcurrentAcquireNeverExceedsTheCap()
        {
            ProxySessionSourceLimiter limiter = new ProxySessionSourceLimiter { MaxSessionsPerSource = 10 };
            IPAddress a = IPAddress.Parse("203.0.113.1");
            int granted = 0;

            Parallel.For(0, 200, _ =>
            {
                if (limiter.TryAcquire(a))
                    System.Threading.Interlocked.Increment(ref granted);
            });

            Assert.Equal(10, granted);
            Assert.Equal(10, limiter.GetCount(a));
        }

        [Fact]
        public async Task TheHttpProxyServerClosesConnectionsOverThePerSourceCapAndReusesFreedSlots()
        {
            using HttpProxyServer server = new HttpProxyServer();
            server.MaxSessionsPerSource = 2;

            using Socket c1 = await ConnectAsync(server.LocalEndPoint);
            using Socket c2 = await ConnectAsync(server.LocalEndPoint);
            using Socket c3 = await ConnectAsync(server.LocalEndPoint);

            Assert.True(await IsClosedByServerAsync(c3));
            Assert.False(await IsClosedByServerAsync(c1));
            Assert.False(await IsClosedByServerAsync(c2));

            c1.Dispose();
            await Task.Delay(300);

            // the idle sessions of c1 is gone once the server notices; a new connection must eventually be admitted
            bool admitted = false;
            for (int i = 0; (i < 20) && !admitted; i++)
            {
                using Socket c4 = await ConnectAsync(server.LocalEndPoint);
                admitted = !await IsClosedByServerAsync(c4);

                if (!admitted)
                    await Task.Delay(250);
            }

            Assert.True(admitted);
        }

        static async Task<Socket> ConnectAsync(IPEndPoint endPoint)
        {
            Socket socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(endPoint);
            return socket;
        }

        static async Task<bool> IsClosedByServerAsync(Socket socket)
        {
            // give the server's accept loop time to admit or drop the connection
            await Task.Delay(300);

            try
            {
                return socket.Poll(0, SelectMode.SelectRead) && (socket.Available == 0);
            }
            catch (SocketException)
            {
                return true;
            }
        }
    }
}
