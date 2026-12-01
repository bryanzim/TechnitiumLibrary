/*
Technitium Library
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns.ClientConnection
{
    public abstract class DnsClientConnection : IDisposable, IAsyncDisposable
    {
        #region variables

        protected const int SOL_SOCKET = 1;
        protected const int SO_BINDTODEVICE = 25;

        protected const int IPPROTO_IP = 0;
        protected const int IP_BIND_ADDRESS_NO_PORT = 24;

        readonly static Timer _maintenanceTimer;
        static readonly object _poolLock = new object();
        const int MAINTENANCE_TIMER_INITIAL_INTERVAL = CONNECTION_EXPIRY;
        const int MAINTENANCE_TIMER_PERIODIC_INTERVAL = CONNECTION_EXPIRY;
        const int CONNECTION_EXPIRY = 15 * 60 * 1000;

        // upper bound of pooled connections per transport protocol pool (TCP, TLS, HTTPS and QUIC each have their own pool)
        internal const int MAX_POOLED_CONNECTIONS = 256;
        static readonly TimeSpan MIN_IDLE_BEFORE_EVICTION = TimeSpan.FromSeconds(5);

        protected readonly NameServerAddress _server;
        protected readonly NetProxy? _proxy;
        protected readonly bool _allowPrivateNameServers;

        const int RETIRED = int.MinValue;
        int _activeQueries; //number of queries in flight; RETIRED once the pool has claimed the connection for disposal
        long _lastQueriedTicks = DateTime.UtcNow.Ticks;

        static IReadOnlyList<NetworkAddress>? _ipv4SourceAddresses;
        static IReadOnlyList<NetworkAddress>? _ipv6SourceAddresses;
        static List<Tuple<IPEndPoint, byte[]?>>? _ipv4SourceEPs;
        static List<Tuple<IPEndPoint, byte[]?>>? _ipv6SourceEPs;

        static readonly ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, TcpClientConnection>> _existingTcpConnections = new ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, TcpClientConnection>>();
        static readonly ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, TlsClientConnection>> _existingTlsConnections = new ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, TlsClientConnection>>();
        static readonly ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, HttpsClientConnection>> _existingHttpsConnections = new ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, HttpsClientConnection>>();
        static readonly ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, QuicClientConnection>> _existingQuicConnections = new ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, QuicClientConnection>>();

        #endregion

        #region constructor

        static DnsClientConnection()
        {
            _maintenanceTimer = new Timer(async delegate (object? state)
            {
                try
                {
                    DateTime expiryTime = DateTime.UtcNow.AddMilliseconds(CONNECTION_EXPIRY * -1);

                    //cleanup unused connections; connections with queries in flight are never expired
                    await DisposeConnectionsAsync(RemoveExpiredConnections(_existingTcpConnections, expiryTime));
                    await DisposeConnectionsAsync(RemoveExpiredConnections(_existingTlsConnections, expiryTime));
                    await DisposeConnectionsAsync(RemoveExpiredConnections(_existingHttpsConnections, expiryTime));
                    await DisposeConnectionsAsync(RemoveExpiredConnections(_existingQuicConnections, expiryTime));
                }
                catch
                { }
            });
            _maintenanceTimer.Change(MAINTENANCE_TIMER_INITIAL_INTERVAL, MAINTENANCE_TIMER_PERIODIC_INTERVAL);
        }

        protected DnsClientConnection(NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
        {
            _server = server;
            _proxy = proxy;
            _allowPrivateNameServers = allowPrivateNameServers;
        }

        #endregion

        #region IDisposable

        bool _disposed;

        protected virtual void Dispose(bool disposing)
        { }

        protected virtual ValueTask DisposeAsyncCore()
        {
            return ValueTask.CompletedTask;
        }

        // A pooled connection is shared and owned by the pool, so a Dispose call from a caller is ignored. It must not latch _disposed, otherwise the
        // pool could never really close the connection when it is retired (DisposeConnectionsAsync clears Pooled and then disposes it).
        public void Dispose()
        {
            if (_disposed || Pooled)
                return;

            Dispose(true);
            GC.SuppressFinalize(this);

            _disposed = true;
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed || Pooled)
                return;

            await DisposeAsyncCore();
            Dispose(false);
            GC.SuppressFinalize(this);

            _disposed = true;
        }

        #endregion

        #region static

        // Looks up or creates the pooled connection. The lookup, the creation and the activity refresh happen under the pool lock so that
        // the maintenance cleanup (which takes the same lock) can neither expire the connection that is being handed out nor remove the
        // per name server dictionary that the connection is being added to.
        //
        // The pool is bounded: it never holds more than maxConnections connections. Name servers can be attacker influenced (glue records, referrals
        // and a TC=1 response force a TCP connection to every address), so when the pool is full the least recently used idle connection is evicted
        // to make room. If nothing can be evicted (all connections are busy or were used within minIdleForEviction) the caller gets a private
        // connection that is not pooled and is really disposed when the caller disposes it. A connection is only added to the pool once it is
        // known to fit, and the lazily connecting connection object holds no socket until its first query.
        internal static T GetPooledConnection<T>(ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> pool, NameServerAddress server, NetProxy? proxy, Func<T> create, int maxConnections = MAX_POOLED_CONNECTIONS, TimeSpan? minIdleForEviction = null, bool allowPrivateNameServers = false) where T : DnsClientConnection
        {
            ConnectionPoolKey poolKey = new ConnectionPoolKey(proxy, allowPrivateNameServers);
            T? connection;
            List<T>? evicted = null;

            lock (_poolLock)
            {
                if (pool.TryGetValue(server, out ConcurrentDictionary<ConnectionPoolKey, T>? existing) && existing.TryGetValue(poolKey, out connection))
                {
                    connection.MarkActive();
                    return connection;
                }

                if (CountConnections(pool) >= maxConnections)
                {
                    evicted = new List<T>(1);

                    if (!TryEvictLeastRecentlyUsed(pool, DateTime.UtcNow - (minIdleForEviction ?? MIN_IDLE_BEFORE_EVICTION), evicted))
                    {
                        //pool is full of busy or recently used connections; do not grow it
                        return create();
                    }
                }

                //look up again, the eviction may have removed the (then empty) per name server dictionary
                if (!pool.TryGetValue(server, out existing))
                {
                    existing = new ConcurrentDictionary<ConnectionPoolKey, T>(ConnectionPoolKeyComparer.Instance);
                    pool[server] = existing;
                }

                connection = create();
                connection.Pooled = true;
                existing[poolKey] = connection;
                connection.MarkActive();
            }

            if (evicted is not null)
                _ = DisposeConnectionsAsync(evicted); //evicted connections are idle and already retired; close them without blocking the caller

            return connection;
        }

        internal static int CountConnections<T>(ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> pool) where T : DnsClientConnection
        {
            int count = 0;

            foreach (KeyValuePair<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> existing in pool)
                count += existing.Value.Count;

            return count;
        }

        // Must be called with the pool lock held. Retires and removes the idle connection that was queried the longest ago, but only if it was last
        // queried before olderThan.
        private static bool TryEvictLeastRecentlyUsed<T>(ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> pool, DateTime olderThan, List<T> evicted) where T : DnsClientConnection
        {
            List<KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>>> candidates = new List<KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>>>();

            foreach (KeyValuePair<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> existing in pool)
            {
                foreach (KeyValuePair<ConnectionPoolKey, T> connection in existing.Value)
                {
                    if (connection.Value.LastQueried < olderThan)
                        candidates.Add(new KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>>(existing.Key, connection));
                }
            }

            candidates.Sort(delegate (KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>> a, KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>> b)
            {
                return a.Value.Value.LastQueried.CompareTo(b.Value.Value.LastQueried);
            });

            foreach (KeyValuePair<NameServerAddress, KeyValuePair<ConnectionPoolKey, T>> candidate in candidates)
            {
                if (!candidate.Value.Value.TryRetire())
                    continue; //query in flight

                if (pool.TryGetValue(candidate.Key, out ConcurrentDictionary<ConnectionPoolKey, T>? connections) && connections.TryRemove(candidate.Value.Key, out T? removed))
                {
                    evicted.Add(removed);

                    if (connections.IsEmpty)
                        pool.TryRemove(candidate.Key, out _);

                    return true;
                }
            }

            return false;
        }

        // Removes connections that are idle past the expiry time and have no query in flight. The empty check and the removal of the per name
        // server dictionary happen under the same lock that GetPooledConnection uses. The removed connections must be disposed by the caller.
        internal static List<T> RemoveExpiredConnections<T>(ConcurrentDictionary<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> pool, DateTime expiryTime) where T : DnsClientConnection
        {
            List<T> removed = new List<T>();

            lock (_poolLock)
            {
                foreach (KeyValuePair<NameServerAddress, ConcurrentDictionary<ConnectionPoolKey, T>> existing in pool)
                {
                    foreach (KeyValuePair<ConnectionPoolKey, T> connection in existing.Value)
                    {
                        if ((connection.Value.LastQueried < expiryTime) && connection.Value.TryRetire())
                        {
                            if (existing.Value.TryRemove(connection.Key, out T? removedConnection))
                                removed.Add(removedConnection);
                        }
                    }

                    if (existing.Value.IsEmpty)
                        pool.TryRemove(existing.Key, out _);
                }
            }

            return removed;
        }

        internal static async Task DisposeConnectionsAsync<T>(List<T> connections) where T : DnsClientConnection
        {
            foreach (T connection in connections)
            {
                connection.Pooled = false;
                await connection.DisposeAsync();
            }
        }

        public static DnsClientConnection GetConnection(NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
        {
            switch (server.Protocol)
            {
                case DnsTransportProtocol.Udp:
                    return new UdpClientConnection(server, proxy, allowPrivateNameServers);

                case DnsTransportProtocol.Tcp:
                    return GetPooledConnection(_existingTcpConnections, server, proxy, delegate () { return new TcpClientConnection(server, proxy, allowPrivateNameServers); }, allowPrivateNameServers: allowPrivateNameServers);

                case DnsTransportProtocol.Tls:
                    return GetPooledConnection(_existingTlsConnections, server, proxy, delegate () { return new TlsClientConnection(server, proxy, allowPrivateNameServers); }, allowPrivateNameServers: allowPrivateNameServers);

                case DnsTransportProtocol.Https:
                    return GetPooledConnection(_existingHttpsConnections, server, proxy, delegate () { return new HttpsClientConnection(server, proxy, allowPrivateNameServers); }, allowPrivateNameServers: allowPrivateNameServers);

                case DnsTransportProtocol.Quic:
                    return GetPooledConnection(_existingQuicConnections, server, proxy, delegate () { return new QuicClientConnection(server, proxy, allowPrivateNameServers); }, allowPrivateNameServers: allowPrivateNameServers);
                default:
                    throw new NotSupportedException("DnsClient protocol not supported: " + server.Protocol.ToString());
            }
        }

        #endregion

        #region protected

        protected static void ValidateResponse(DnsDatagram request, DnsDatagram response, bool udpTransport = false)
        {
            if (!response.IsResponse)
                throw new DnsClientResponseValidationException("Invalid response was received: QR flag not set to response (1).");

            if (response.OPCODE != request.OPCODE)
                throw new DnsClientResponseValidationException("Invalid response was received: OPCODE mismatch.");

            if (response.Question.Count == request.Question.Count)
            {
                for (int i = 0; i < response.Question.Count; i++)
                {
                    //RFC 1035 §2.3.3 compares QNAME case-insensitively. Ordinal comparison is only for RFC 5452 0x20 randomization.
                    bool matchCase = request.Question[i].IsNameCaseRandomized;

                    if (request.Question[i].ZoneCut is null)
                    {
                        if (!QNameEquals(response.Question[i].Name, request.Question[i].Name, matchCase))
                            throw new DnsClientResponseValidationException("Invalid response was received: QNAME mismatch.");

                        if (response.Question[i].Type != request.Question[i].Type)
                            throw new DnsClientResponseValidationException("Invalid response was received: QTYPE mismatch.");
                    }
                    else
                    {
                        if (!QNameEquals(response.Question[i].Name, request.Question[i].MinimizedName, matchCase))
                            throw new DnsClientResponseValidationException("Invalid response was received: QNAME mismatch.");

                        if (response.Question[i].Type != request.Question[i].MinimizedType)
                            throw new DnsClientResponseValidationException("Invalid response was received: QTYPE mismatch.");
                    }

                    if (response.Question[i].Class != request.Question[i].Class)
                        throw new DnsClientResponseValidationException("Invalid response was received: QCLASS mismatch.");
                }

                EDnsClientSubnetOptionData? requestECS = request.GetEDnsClientSubnetOption();
                EDnsClientSubnetOptionData? responseECS = response.GetEDnsClientSubnetOption();
                if (requestECS is null)
                {
                    if (responseECS is not null)
                        response.ShadowHideEDnsClientSubnetOption(); //hide unexpected ECS in response
                }
                else
                {
                    if (responseECS is not null)
                    {
                        if (!IsCompatibleEcsResponse(requestECS, responseECS))
                            throw new DnsClientResponseValidationException("Invalid response was received: EDNS Client Subnet option mismatch.");
                    }
                }
            }
            else
            {
                // UDP: a FormatError/Refused with QDCOUNT!=1 skips QNAME/0x20 checks; an off-path spoofer
                // only needs the ID. Treat as spoofed so DnsClient does not strip EDNS or poison failure state.
                if (udpTransport)
                    throw new DnsClientResponseSpoofedException("Invalid response was received: question count mismatch.");

                switch (response.RCODE)
                {
                    case DnsResponseCode.FormatError:
                    case DnsResponseCode.Refused:
                        break;

                    default:
                        throw new DnsClientResponseValidationException("Invalid response was received: question count mismatch.");
                }
            }

            if (response.Identifier != request.Identifier)
                throw new DnsClientResponseSpoofedException("Invalid response was received: query ID mismatch."); //possible spoof attempt for UDP transport since QNAME, QTYPE, & QCLASS match but ID does not match
        }

        // Expose the UDP question-count rule for unit tests without opening a socket.
        internal static void ValidateResponseForTests(DnsDatagram request, DnsDatagram response, bool udpTransport)
        {
            ValidateResponse(request, response, udpTransport);
        }

        private static bool QNameEquals(string responseName, string? requestName, bool matchCase)
        {
            if ((responseName is null) || (requestName is null))
                return false;

            if (matchCase)
                return responseName.Equals(requestName, StringComparison.Ordinal);

            return DnsDatagram.EqualsIgnoreCaseAscii(responseName, requestName);
        }

        //RFC 7871 allows a shorter source prefix when the address matches under that prefix.
        //A different family, longer source, or address outside the response prefix is rejected.
        internal static bool IsCompatibleEcsResponse(EDnsClientSubnetOptionData requestECS, EDnsClientSubnetOptionData responseECS)
        {
            if ((requestECS is null) || (responseECS is null))
                return false;

            if (requestECS.Family != responseECS.Family)
                return false;

            if (responseECS.SourcePrefixLength > requestECS.SourcePrefixLength)
                return false;

            NetworkAddress requestPrefix = new NetworkAddress(requestECS.Address, responseECS.SourcePrefixLength);
            NetworkAddress responsePrefix = new NetworkAddress(responseECS.Address, responseECS.SourcePrefixLength);
            return requestPrefix.Equals(responsePrefix);
        }

        protected static Tuple<IPEndPoint, byte[]?>? GetIPv4SourceEP()
        {
            if (_ipv4SourceEPs is null)
                return null;

            switch (_ipv4SourceEPs.Count)
            {
                case 0:
                    return null;

                case 1:
                    return _ipv4SourceEPs[0];

                default:
                    return _ipv4SourceEPs[RandomNumberGenerator.GetInt32(0, _ipv4SourceEPs.Count)];
            }
        }

        protected static Tuple<IPEndPoint, byte[]?>? GetIPv6SourceEP()
        {
            if (_ipv6SourceEPs is null)
                return null;

            switch (_ipv6SourceEPs.Count)
            {
                case 0:
                    return null;

                case 1:
                    return _ipv6SourceEPs[0];

                default:
                    return _ipv6SourceEPs[RandomNumberGenerator.GetInt32(0, _ipv6SourceEPs.Count)];
            }
        }

        #endregion

        #region private

        private static void FindEndPointsFor(NetworkAddress networkAddress, List<Tuple<IPEndPoint, byte[]?>> endPoints)
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                foreach (UnicastIPAddressInformation ip in nic.GetIPProperties().UnicastAddresses)
                {
                    if (networkAddress.Contains(ip.Address))
                    {
                        if (Environment.OSVersion.Platform == PlatformID.Unix)
                            endPoints.Add(new Tuple<IPEndPoint, byte[]?>(new IPEndPoint(ip.Address, 0), Encoding.Latin1.GetBytes(nic.Name)));
                        else
                            endPoints.Add(new Tuple<IPEndPoint, byte[]?>(new IPEndPoint(ip.Address, 0), null));

                        if (networkAddress.IsHostAddress)
                            return;
                    }
                }
            }
        }

        #endregion

        #region public

        public abstract Task<DnsDatagram> QueryAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken);

        // Runs a query on a pooled connection while keeping it from being expired by the pool maintenance: the connection counts as busy
        // while the query is in flight and its last queried time is refreshed when the query completes.
        protected async Task<DnsDatagram> TrackQueryAsync(Func<Task<DnsDatagram>> query)
        {
            if (Interlocked.Increment(ref _activeQueries) < 0)
            {
                Interlocked.Decrement(ref _activeQueries);
                throw new ObjectDisposedException(GetType().Name);
            }

            MarkActive();

            try
            {
                return await query();
            }
            finally
            {
                MarkActive();
                Interlocked.Decrement(ref _activeQueries);
            }
        }

        internal void MarkActive()
        {
            Interlocked.Exchange(ref _lastQueriedTicks, DateTime.UtcNow.Ticks);
        }

        // Claims an idle connection for disposal. Fails when a query is in flight, and once it succeeds no new query can start on the connection.
        internal bool TryRetire()
        {
            return Interlocked.CompareExchange(ref _activeQueries, RETIRED, 0) == 0;
        }

        #endregion

        #region properties

        public NameServerAddress Server
        { get { return _server; } }

        internal DateTime LastQueried
        { get { return new DateTime(Interlocked.Read(ref _lastQueriedTicks), DateTimeKind.Utc); } }

        internal int ActiveQueries
        {
            get
            {
                int active = Volatile.Read(ref _activeQueries);
                return active < 0 ? 0 : active;
            }
        }

        internal bool Pooled { get; set; }
        public NetProxy? NetProxy
        { get { return _proxy; } }

        public static IReadOnlyList<NetworkAddress> IPv4SourceAddresses
        {
            get
            {
                if (_ipv4SourceAddresses is null)
                    _ipv4SourceAddresses = new NetworkAddress[] { new NetworkAddress(IPAddress.Any, 32) };

                return _ipv4SourceAddresses;
            }
            set
            {
                if ((value is null) || (value.Count == 0) || ((value.Count == 1) && value[0].Address.Equals(IPAddress.Any) && value[0].IsHostAddress))
                {
                    if (_ipv4SourceEPs is null)
                        return; //prevent socket pool recreation

                    _ipv4SourceAddresses = null;
                    _ipv4SourceEPs = null;
                }
                else
                {
                    if (value.Count > byte.MaxValue)
                        throw new ArgumentOutOfRangeException(nameof(IPv4SourceAddresses), "Networks cannot be more than 255.");

                    if (value.HasSameItems(_ipv4SourceAddresses))
                        return; //prevent socket pool recreation

                    List<Tuple<IPEndPoint, byte[]?>> ipv4SourceEPs = new List<Tuple<IPEndPoint, byte[]?>>(value.Count);

                    foreach (NetworkAddress networkAddress in value)
                    {
                        if (networkAddress.AddressFamily != AddressFamily.InterNetwork)
                            throw new ArgumentException("Source address must be an IPv4 address.", nameof(IPv4SourceAddresses));

                        FindEndPointsFor(networkAddress, ipv4SourceEPs);
                    }

                    _ipv4SourceAddresses = value;
                    _ipv4SourceEPs = ipv4SourceEPs;
                }

                UdpClientConnection.ReCreateSocketPoolIPv4();
            }
        }

        public static IReadOnlyList<NetworkAddress> IPv6SourceAddresses
        {
            get
            {
                if (_ipv6SourceAddresses is null)
                    _ipv6SourceAddresses = new NetworkAddress[] { new NetworkAddress(IPAddress.IPv6Any, 128) };

                return _ipv6SourceAddresses;
            }
            set
            {
                if ((value is null) || (value.Count == 0) || ((value.Count == 1) && value[0].Address.Equals(IPAddress.IPv6Any) && value[0].IsHostAddress))
                {
                    if (_ipv6SourceEPs is null)
                        return; //prevent socket pool recreation

                    _ipv6SourceAddresses = null;
                    _ipv6SourceEPs = null;
                }
                else
                {
                    if (value.Count > byte.MaxValue)
                        throw new ArgumentOutOfRangeException(nameof(IPv6SourceAddresses), "Networks cannot be more than 255.");

                    if (value.HasSameItems(_ipv6SourceAddresses))
                        return; //prevent socket pool recreation

                    List<Tuple<IPEndPoint, byte[]?>> ipv6SourceEPs = new List<Tuple<IPEndPoint, byte[]?>>(value.Count);

                    foreach (NetworkAddress networkAddress in value)
                    {
                        if (networkAddress.AddressFamily != AddressFamily.InterNetworkV6)
                            throw new ArgumentException("Source address must be an IPv6 address.", nameof(IPv6SourceAddresses));

                        FindEndPointsFor(networkAddress, ipv6SourceEPs);
                    }

                    _ipv6SourceAddresses = value;
                    _ipv6SourceEPs = ipv6SourceEPs;
                }

                UdpClientConnection.ReCreateSocketPoolIPv6();
            }
        }

        #endregion
    }
}
