using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsConnectionPoolCleanupTests
    {
        sealed class FakeConnection : DnsClientConnection
        {
            readonly Task _gate;
            public readonly TaskCompletionSource Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            public FakeConnection(NameServerAddress server, NetProxy proxy, Task gate = null)
                : base(server, proxy)
            {
                _gate = gate ?? Task.CompletedTask;
            }

            public int CleanupCount;

            protected override void Dispose(bool disposing)
            {
                if (disposing && !Pooled)
                    Interlocked.Increment(ref CleanupCount);
            }

            protected override ValueTask DisposeAsyncCore()
            {
                if (!Pooled)
                    Interlocked.Increment(ref CleanupCount);

                return ValueTask.CompletedTask;
            }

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

        static NameServerAddress Server()
        {
            return new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp);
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

        static readonly DateTime FarFuture = DateTime.UtcNow.AddDays(1);

        [Fact]
        public async Task ConnectionWithAQueryInFlightIsNotExpiredOrRemoved()
        {
            NameServerAddress server = Server();
            TaskCompletionSource gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            FakeConnection connection = DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null, gate.Task));
            Task<DnsDatagram> query = connection.QueryAsync(Request(), 1000, 1, CancellationToken.None);
            await connection.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.Equal(1, connection.ActiveQueries);

            //connection looks idle by time (expiry in the future) but has a query in flight
            Assert.Empty(DnsClientConnection.RemoveExpiredConnections(pool, FarFuture));
            Assert.True(pool.ContainsKey(server));

            gate.SetResult();
            await query;

            Assert.Equal(0, connection.ActiveQueries);

            //now idle: it can be expired and the empty per server dictionary is removed with it
            Assert.Single(DnsClientConnection.RemoveExpiredConnections(pool, FarFuture));
            Assert.False(pool.ContainsKey(server));
        }

        [Fact]
        public async Task LastQueriedIsRefreshedWhenTheQueryCompletes()
        {
            NameServerAddress server = Server();
            TaskCompletionSource gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            FakeConnection connection = DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null, gate.Task));
            Task<DnsDatagram> query = connection.QueryAsync(Request(), 1000, 1, CancellationToken.None);
            await connection.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

            DateTime startedAt = connection.LastQueried;
            await Task.Delay(100);
            gate.SetResult();
            await query;

            Assert.True(connection.LastQueried >= startedAt.AddMilliseconds(50), "LastQueried must reflect the completion time of a long query.");

            //a connection whose long query just completed must not be considered idle for the full expiry window
            Assert.Empty(DnsClientConnection.RemoveExpiredConnections(pool, startedAt.AddMilliseconds(10)));
        }

        [Fact]
        public async Task RetiredConnectionRejectsNewQueries()
        {
            NameServerAddress server = Server();
            FakeConnection connection = new FakeConnection(server, null);

            Assert.True(connection.TryRetire());
            await Assert.ThrowsAsync<ObjectDisposedException>(() => connection.QueryAsync(Request(), 1000, 1, CancellationToken.None));
            Assert.Equal(0, connection.ActiveQueries);
        }

        [Fact]
        public async Task ConnectionWithAQueryInFlightCannotBeRetired()
        {
            NameServerAddress server = Server();
            TaskCompletionSource gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            FakeConnection connection = new FakeConnection(server, null, gate.Task);

            Task<DnsDatagram> query = connection.QueryAsync(Request(), 1000, 1, CancellationToken.None);
            await connection.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.False(connection.TryRetire());

            gate.SetResult();
            await query;

            Assert.True(connection.TryRetire());
        }

        [Fact]
        public async Task ConcurrentCleanupNeverOrphansAPooledConnection()
        {
            NameServerAddress server = Server();
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            int created = 0;
            int removed = 0;
            volatile_bool done = new volatile_bool();

            Task getter = Task.Run(delegate ()
            {
                for (int i = 0; i < 20000; i++)
                {
                    DnsClientConnection.GetPooledConnection(pool, server, null, delegate ()
                    {
                        Interlocked.Increment(ref created);
                        return new FakeConnection(server, null);
                    });
                }

                done.Value = true;
            });

            Task cleaner = Task.Run(delegate ()
            {
                while (!done.Value)
                    Interlocked.Add(ref removed, DnsClientConnection.RemoveExpiredConnections(pool, FarFuture).Count);
            });

            await Task.WhenAll(getter, cleaner);

            int present = 0;
            foreach (var perServer in pool)
                present += perServer.Value.Count;

            //every connection that was ever created is either still reachable from the pool or was handed to the cleanup for disposal
            Assert.Equal(created, removed + present);
        }

        [Fact]
        public async Task DisposeWhilePooledDoesNotLatchAndPoolExpiryRunsRealCleanup()
        {
            NameServerAddress server = Server();
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, FakeConnection>> pool = Pool();

            FakeConnection connection = DnsClientConnection.GetPooledConnection(pool, server, null, () => new FakeConnection(server, null));
            await connection.QueryAsync(Request(), 1000, 1, CancellationToken.None);

            //a caller disposing a pooled connection must be ignored and must not latch the disposed state
            connection.Dispose();
            await connection.DisposeAsync();
            Assert.Equal(0, connection.CleanupCount);

            await DnsClientConnection.DisposeConnectionsAsync(DnsClientConnection.RemoveExpiredConnections(pool, FarFuture));

            Assert.False(connection.Pooled);
            Assert.Equal(1, connection.CleanupCount);

            //second dispose is a no-op
            await connection.DisposeAsync();
            Assert.Equal(1, connection.CleanupCount);
        }

        [Fact]
        public async Task ExpiredPooledTcpConnectionClosesItsSocket()
        {
            NameServerAddress server = Server();
            ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, TcpClientConnection>> pool = new();

            TcpClientConnection connection = DnsClientConnection.GetPooledConnection(pool, server, null, () => new TcpClientConnection(server, null));

            using Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            typeof(TcpClientConnection).GetField("_socket", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(connection, socket);

            await connection.DisposeAsync(); //ignored while pooled
            Assert.False(socket.SafeHandle.IsClosed);

            await DnsClientConnection.DisposeConnectionsAsync(DnsClientConnection.RemoveExpiredConnections(pool, FarFuture));

            Assert.True(socket.SafeHandle.IsClosed);
        }

        sealed class volatile_bool
        {
            volatile bool _value;

            public bool Value
            {
                get { return _value; }
                set { _value = value; }
            }
        }
    }
}
