using System;
using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsConnectionPoolBoundTests
    {
        sealed class FakeConnection : DnsClientConnection
        {
            readonly Task _gate;
            public readonly TaskCompletionSource Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            public int CleanupCount;

            public FakeConnection(NameServerAddress server, NetProxy proxy, Task gate = null)
                : base(server, proxy)
            {
                _gate = gate ?? Task.CompletedTask;
            }

            protected override ValueTask DisposeAsyncCore()
            {
                Interlocked.Increment(ref CleanupCount);
                return ValueTask.CompletedTask;
            }

            public bool IsPooled { get { return Pooled; } }

            public override Task<DnsDatagram> QueryAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken)
            {
                return TrackQueryAsync(async delegate ()
                {
                    Started.TrySetResult();
                    await _gate;
                    return request;
                });
            }
        }

        static readonly TimeSpan EvictAnything = TimeSpan.FromHours(-1);

        static NameServerAddress Server(int i)
        {
            return new NameServerAddress(new IPEndPoint(new IPAddress(new byte[] { 10, 0, (byte)(i / 256), (byte)(i % 256) }), 53), DnsTransportProtocol.Tcp);
        }

        static DnsDatagram Request()
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }

        static ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> Pool()
        {
            return new ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>>();
        }

        static FakeConnection Get(ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool, int i, NetProxy proxy, int max, TimeSpan minIdle, Task gate = null)
        {
            NameServerAddress server = Server(i);
            return DnsClientConnection.GetPooledConnection(pool, server, proxy, () => new FakeConnection(server, proxy, gate), max, minIdle);
        }

        [Fact]
        public void PoolStaysBoundedUnderManyDistinctServers()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            for (int i = 0; i < 1000; i++)
            {
                Get(pool, i, null, 16, EvictAnything);
                Assert.True(DnsClientConnection.CountConnections(pool) <= 16);
            }

            Assert.Equal(16, DnsClientConnection.CountConnections(pool));
            Assert.Equal(16, pool.Count);
        }

        [Fact]
        public async Task LeastRecentlyUsedIdleConnectionIsEvictedAndClosed()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            FakeConnection c0 = Get(pool, 0, null, 3, EvictAnything);
            await Task.Delay(20);
            FakeConnection c1 = Get(pool, 1, null, 3, EvictAnything);
            await Task.Delay(20);
            FakeConnection c2 = Get(pool, 2, null, 3, EvictAnything);
            await Task.Delay(20);

            //use c0 again so c1 becomes the least recently used one
            Assert.Same(c0, Get(pool, 0, null, 3, EvictAnything));
            await Task.Delay(20);

            FakeConnection c3 = Get(pool, 3, null, 3, EvictAnything);

            Assert.Equal(3, DnsClientConnection.CountConnections(pool));
            Assert.False(pool.ContainsKey(Server(1)));
            Assert.True(pool.ContainsKey(Server(0)));
            Assert.True(pool.ContainsKey(Server(2)));
            Assert.True(pool.ContainsKey(Server(3)));

            //evicted connection is retired and really disposed
            Assert.False(c1.IsPooled);
            for (int i = 0; i < 100 && c1.CleanupCount == 0; i++)
                await Task.Delay(10);
            Assert.Equal(1, c1.CleanupCount);
            Assert.Equal(0, c0.CleanupCount);
            Assert.Equal(0, c2.CleanupCount);
            Assert.Equal(0, c3.CleanupCount);
        }

        [Fact]
        public async Task BusyConnectionsAreNeverEvictedAndOverflowIsNotPooled()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();
            TaskCompletionSource gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            FakeConnection[] busy = new FakeConnection[4];
            Task[] queries = new Task[4];

            for (int i = 0; i < busy.Length; i++)
            {
                busy[i] = Get(pool, i, null, 4, EvictAnything, gate.Task);
                queries[i] = busy[i].QueryAsync(Request(), 1000, 1, CancellationToken.None);
                await busy[i].Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            }

            FakeConnection overflow = Get(pool, 100, null, 4, EvictAnything);

            Assert.Equal(4, DnsClientConnection.CountConnections(pool));
            Assert.False(overflow.IsPooled);
            Assert.False(pool.ContainsKey(Server(100)));

            //the caller owns the overflow connection and its dispose is not ignored
            await overflow.DisposeAsync();
            Assert.Equal(1, overflow.CleanupCount);

            foreach (FakeConnection connection in busy)
            {
                Assert.True(connection.IsPooled);
                Assert.Equal(0, connection.CleanupCount);
            }

            gate.SetResult();
            await Task.WhenAll(queries);
        }

        [Fact]
        public void RecentlyUsedConnectionsAreNotEvictedByDefaultIdleThreshold()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            for (int i = 0; i < 8; i++)
                DnsClientConnection.GetPooledConnection(pool, Server(i), null, () => new FakeConnection(Server(0), null), 8);

            //a flood of new servers cannot push out connections that were just handed out; the flood is served unpooled
            for (int i = 8; i < 100; i++)
            {
                FakeConnection overflow = DnsClientConnection.GetPooledConnection(pool, Server(i), null, () => new FakeConnection(Server(0), null), 8);
                Assert.False(overflow.IsPooled);
            }

            Assert.Equal(8, DnsClientConnection.CountConnections(pool));
        }

        [Fact]
        public void EqualProxyConfigurationsShareOnePoolEntry()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();
            NameServerAddress server = Server(1);

            FakeConnection first = DnsClientConnection.GetPooledConnection(pool, server, NetProxy.CreateSocksProxy("127.0.0.1", 1080, new NetworkCredential("u", "p")), () => new FakeConnection(server, null));

            for (int i = 0; i < 50; i++)
            {
                NetProxy same = NetProxy.CreateSocksProxy("127.0.0.1", 1080, new NetworkCredential("u", "p"));
                Assert.Same(first, DnsClientConnection.GetPooledConnection(pool, server, same, () => new FakeConnection(server, same)));
            }

            Assert.Equal(1, DnsClientConnection.CountConnections(pool));
        }

        [Fact]
        public void DifferentProxyConfigurationsAreKeptApart()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();
            NameServerAddress server = Server(1);

            NetProxy[] proxies =
            {
                null,
                NetProxy.CreateSocksProxy("127.0.0.1", 1080),
                NetProxy.CreateSocksProxy("127.0.0.1", 1081),
                NetProxy.CreateHttpProxy("127.0.0.1", 1080),
                NetProxy.CreateSocksProxy("127.0.0.1", 1080, new NetworkCredential("u", "p")),
                NetProxy.CreateSocksProxy("127.0.0.1", 1080, new NetworkCredential("u", "other")),
            };

            foreach (NetProxy proxy in proxies)
                DnsClientConnection.GetPooledConnection(pool, server, proxy, () => new FakeConnection(server, proxy));

            Assert.Equal(proxies.Length, DnsClientConnection.CountConnections(pool));

            //via proxy chain is part of the identity
            NetProxy chained = NetProxy.CreateSocksProxy("127.0.0.1", 1080);
            chained.ViaProxy = NetProxy.CreateHttpProxy("127.0.0.2", 8080);
            DnsClientConnection.GetPooledConnection(pool, server, chained, () => new FakeConnection(server, chained));
            Assert.Equal(proxies.Length + 1, DnsClientConnection.CountConnections(pool));

            NetProxy chained2 = NetProxy.CreateSocksProxy("127.0.0.1", 1080);
            chained2.ViaProxy = NetProxy.CreateHttpProxy("127.0.0.2", 8080);
            DnsClientConnection.GetPooledConnection(pool, server, chained2, () => new FakeConnection(server, chained2));
            Assert.Equal(proxies.Length + 1, DnsClientConnection.CountConnections(pool));
        }

        [Fact]
        public void PoolKeyComparerHandlesNullAndNoProxy()
        {
            NetProxyPoolKeyComparer comparer = NetProxyPoolKeyComparer.Instance;
            NetProxy proxy = NetProxy.CreateSocksProxy("127.0.0.1", 1080);

            Assert.True(comparer.Equals(null, null));
            Assert.False(comparer.Equals(proxy, null));
            Assert.False(comparer.Equals(proxy, NetProxy.NONE));
            Assert.True(comparer.Equals(NetProxy.NONE, NetProxy.NONE));
            Assert.Equal(comparer.GetHashCode(proxy), comparer.GetHashCode(NetProxy.CreateSocksProxy("127.0.0.1", 1080)));
        }

        [Fact]
        public void AllowPrivateNameServersPolicyIsolatesPoolEntries()
        {
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();
            NameServerAddress server = Server(1);

            FakeConnection restrictive = DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null), allowPrivateNameServers: false);
            FakeConnection permissive = DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null), allowPrivateNameServers: true);

            Assert.NotSame(restrictive, permissive);
            Assert.Equal(2, DnsClientConnection.CountConnections(pool));
            Assert.Same(restrictive, DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null), allowPrivateNameServers: false));
            Assert.Same(permissive, DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null), allowPrivateNameServers: true));
        }
    }
}
