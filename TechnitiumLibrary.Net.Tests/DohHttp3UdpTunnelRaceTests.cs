using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DohHttp3UdpTunnelRaceTests
    {
        static HttpsClientConnection CreateConnection()
        {
            return new HttpsClientConnection(new NameServerAddress(new Uri("h3://dns.example.com/dns-query")), null);
        }

        static UdpTunnelProxy CreateTunnel()
        {
            Socket remoteSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            remoteSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));

            return new UdpTunnelProxy(remoteSocket, new IPEndPoint(IPAddress.Loopback, 9));
        }

        [Fact]
        public async Task ConcurrentCallersShareASingleTunnel()
        {
            using (HttpsClientConnection connection = CreateConnection())
            {
                int created = 0;
                List<UdpTunnelProxy> all = new List<UdpTunnelProxy>();

                try
                {
                    Func<CancellationToken, Task<UdpTunnelProxy>> factory = async delegate (CancellationToken ct)
                    {
                        Interlocked.Increment(ref created);
                        await Task.Delay(100, ct); //widen the race window

                        UdpTunnelProxy tunnel = CreateTunnel();
                        lock (all)
                            all.Add(tunnel);

                        return tunnel;
                    };

                    Task<UdpTunnelProxy>[] tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() => connection.GetUdpTunnelProxyAsync(factory, CancellationToken.None))).ToArray();
                    UdpTunnelProxy[] results = await Task.WhenAll(tasks);

                    Assert.Equal(1, created);
                    Assert.All(results, r => Assert.Same(results[0], r));
                }
                finally
                {
                    foreach (UdpTunnelProxy tunnel in all)
                        tunnel.Dispose();
                }
            }
        }

        [Fact]
        public async Task BrokenTunnelIsReplacedExactlyOnceUnderConcurrency()
        {
            using (HttpsClientConnection connection = CreateConnection())
            {
                int created = 0;
                List<UdpTunnelProxy> all = new List<UdpTunnelProxy>();

                try
                {
                    Func<CancellationToken, Task<UdpTunnelProxy>> factory = async delegate (CancellationToken ct)
                    {
                        Interlocked.Increment(ref created);
                        await Task.Delay(50, ct);

                        UdpTunnelProxy tunnel = CreateTunnel();
                        lock (all)
                            all.Add(tunnel);

                        return tunnel;
                    };

                    UdpTunnelProxy first = await connection.GetUdpTunnelProxyAsync(factory, CancellationToken.None);
                    Assert.Same(first, await connection.GetUdpTunnelProxyAsync(factory, CancellationToken.None));
                    Assert.Equal(1, created);

                    first.Dispose();
                    Assert.True(first.IsBroken);

                    UdpTunnelProxy[] results = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Task.Run(() => connection.GetUdpTunnelProxyAsync(factory, CancellationToken.None))));

                    Assert.Equal(2, created);
                    Assert.NotSame(first, results[0]);
                    Assert.False(results[0].IsBroken);
                    Assert.All(results, r => Assert.Same(results[0], r));
                }
                finally
                {
                    foreach (UdpTunnelProxy tunnel in all)
                        tunnel.Dispose();
                }
            }
        }

        [Fact]
        public async Task FailedCreationReleasesTheLockAndDoesNotCacheAnything()
        {
            using (HttpsClientConnection connection = CreateConnection())
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => connection.GetUdpTunnelProxyAsync(ct => throw new InvalidOperationException("boom"), CancellationToken.None));

                UdpTunnelProxy tunnel = await connection.GetUdpTunnelProxyAsync(ct => Task.FromResult(CreateTunnel()), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

                try
                {
                    Assert.False(tunnel.IsBroken);
                }
                finally
                {
                    tunnel.Dispose();
                }
            }
        }

        [Fact]
        public async Task WaitingCallerHonoursCancellation()
        {
            using (HttpsClientConnection connection = CreateConnection())
            {
                TaskCompletionSource<UdpTunnelProxy> gate = new TaskCompletionSource<UdpTunnelProxy>();

                Task<UdpTunnelProxy> creator = connection.GetUdpTunnelProxyAsync(ct => gate.Task, CancellationToken.None);

                using (CancellationTokenSource cts = new CancellationTokenSource(100))
                {
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connection.GetUdpTunnelProxyAsync(ct => Task.FromResult(CreateTunnel()), cts.Token));
                }

                UdpTunnelProxy tunnel = CreateTunnel();

                try
                {
                    gate.SetResult(tunnel);
                    Assert.Same(tunnel, await creator);
                }
                finally
                {
                    tunnel.Dispose();
                }
            }
        }
    }
}
