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
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net.Dns;

namespace TechnitiumLibrary.Net.Proxy
{
    public enum SocksAddressType : byte
    {
        IPv4Address = 0x01,
        DomainName = 0x03,
        IPv6Address = 0x04
    }

    public class SocksProxyServer : IDisposable
    {
        #region variables

        const int CLIENT_WAIT_TIMEOUT = 30000;

        readonly IPEndPoint _localEP;
        readonly IProxyServerConnectionManager _connectionManager;
        readonly IProxyServerAuthenticationManager? _authenticationManager;

        readonly Socket _listener;
        readonly ConcurrentDictionary<ProxyServerSession, object?> _sessions = new ConcurrentDictionary<ProxyServerSession, object?>();
        readonly int _maxSessions;
        readonly bool _allowLocalDestinations;
        readonly ProxySessionSourceLimiter _sourceLimiter = new ProxySessionSourceLimiter();
        TimeSpan _udpAssociateIdleTimeout = DefaultUdpAssociateIdleTimeout;

        // A UDP ASSOCIATE session that forwards no datagram in either direction for this long is closed, even if the TCP control connection stays open.
        internal static readonly TimeSpan DefaultUdpAssociateIdleTimeout = TimeSpan.FromMinutes(5);

        #endregion

        #region constructors

        public SocksProxyServer(IProxyServerConnectionManager? connectionManager = null, IProxyServerAuthenticationManager? authenticationManager = null, int backlog = 10, int maxSessions = HttpProxyServer.DefaultMaxSessions, bool allowLocalDestinations = false)
            : this(new IPEndPoint(IPAddress.Loopback, 0), connectionManager, authenticationManager, backlog, maxSessions, allowLocalDestinations)
        { }

        // allowLocalDestinations: when the connection manager forwards to another proxy (ResolvesDestinationsLocally=false), loopback/private/link-local/metadata
        // destinations are refused unless this is true, so a proxy client cannot reach the upstream proxy's own network.
        public SocksProxyServer(IPEndPoint localEP, IProxyServerConnectionManager? connectionManager = null, IProxyServerAuthenticationManager? authenticationManager = null, int backlog = 10, int maxSessions = HttpProxyServer.DefaultMaxSessions, bool allowLocalDestinations = false)
        {
            if (maxSessions < 1)
                throw new ArgumentOutOfRangeException(nameof(maxSessions));

            _listener = new Socket(localEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            _listener.Bind(localEP);
            _listener.Listen(backlog);
            _listener.NoDelay = true;

            _localEP = (IPEndPoint)_listener.LocalEndPoint!;
            _connectionManager = connectionManager ?? new DefaultProxyServerConnectionManager();
            _authenticationManager = HttpProxyServer.WrapAuthenticationManager(authenticationManager);
            _maxSessions = maxSessions;
            _allowLocalDestinations = allowLocalDestinations;

            //accept requests async
            int tasks = Environment.ProcessorCount;
            for (int i = 0; i < tasks; i++)
                _ = Task.Factory.StartNew(AcceptRequestAsync, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
        }

        #endregion

        #region IDisposable

        bool _disposed;

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                _listener?.Dispose();

                foreach (KeyValuePair<ProxyServerSession, object?> session in _sessions)
                    session.Key.Dispose();

                _sessions.Clear();
            }

            _disposed = true;
        }

        #endregion

        #region private

        private async Task AcceptRequestAsync()
        {
            try
            {
                while (!_disposed)
                {
                    Socket socket;

                    try
                    {
                        socket = await _listener.AcceptAsync();
                    }
                    catch (Exception ex) when (ShouldContinueAcceptLoop(ex, _disposed))
                    {
                        await Task.Delay(AcceptLoopBackoffMilliseconds);
                        continue;
                    }

                    if (_sessions.Count >= _maxSessions)
                    {
                        socket.Dispose();
                        continue;
                    }

                    if (!_sourceLimiter.TryAcquire(socket, out IPAddress? source))
                    {
                        socket.Dispose();
                        continue;
                    }

                    ProxyServerSession session = new ProxyServerSession(socket, _localEP, _connectionManager, _authenticationManager, _allowLocalDestinations, _udpAssociateIdleTimeout);

                    session.Disposed += delegate (object? sender, EventArgs e)
                    {
                        if (_sessions.TryRemove((sender as ProxyServerSession)!, out _))
                            _sourceLimiter.Release(source!);
                    };

                    if (_sessions.TryAdd(session, null))
                    {
                        _ = session.StartAsync();
                    }
                    else
                    {
                        _sourceLimiter.Release(source!);
                        session.Dispose();
                    }
                }
            }
            finally
            {
                Dispose();
            }
        }

        internal const int AcceptLoopBackoffMilliseconds = 50;
        internal const int MaxUdpAllowedRemotes = 256;
        internal const int NegativeUdpResolveTtlMs = 30000;

        internal static bool ShouldContinueAcceptLoop(Exception ex, bool disposed)
        {
            if (disposed || (ex is ObjectDisposedException))
                return false;

            return ex is SocketException;
        }

        internal static void RememberUdpDestination(ConcurrentDictionary<string, long> allowedRemotes, EndPoint destination)
        {
            TryRememberUdpDestination(allowedRemotes, destination);
        }

        // Returns true when the destination is in the allow-list afterwards (newly recorded or already known); false when the cap rejected it.
        static bool TryRememberUdpDestination(ConcurrentDictionary<string, long> allowedRemotes, EndPoint destination)
        {
            if ((allowedRemotes is null) || (destination is null))
                return false;

            string? key = UdpPeerKey(destination);
            if (key is null)
                return false;

            if (allowedRemotes.ContainsKey(key))
                return true;

            if (allowedRemotes.Count >= MaxUdpAllowedRemotes)
                return false;

            // Positive allow entries do not expire (ExpiresTick = 0).
            allowedRemotes[key] = 0;
            return true;
        }

        // Returns false when the destination must not be forwarded (local/blocked). True means recorded or already known.
        internal static async Task<bool> RememberUdpDestinationAsync(ConcurrentDictionary<string, long> allowedRemotes, EndPoint destination, bool resolveDomains = true, CancellationToken cancellationToken = default, bool blockLocalDestinations = false, Func<string, CancellationToken, Task<IPAddress[]>>? resolver = null)
        {
            if ((allowedRemotes is null) || (destination is null))
                return false;

            if (blockLocalDestinations && HttpProxyServer.IsLocalDestination(destination))
                return false;

            // The domain key stays in the allow-list once seen, so its resolution runs only on first sight of (domain,port);
            // a destination rejected by the cap is never recorded, so it must not trigger a lookup per datagram either.
            string? key = UdpPeerKey(destination);
            if (key is null)
                return false;

            // Negative entries (DNS failure / all-local answers) are stored as "!domain:port" with a short TTL so transient failures can recover.
            string negativeKey = "!" + key;
            if (IsActiveNegativeUdpEntry(allowedRemotes, negativeKey))
                return false;

            if (allowedRemotes.ContainsKey(key))
                return true;

            // At the cap nothing new can be recorded, so the datagram is dropped without spending a DNS lookup on it.
            if (allowedRemotes.Count >= MaxUdpAllowedRemotes)
                return false;

            // Resolve domain destinations once so replies must match a concrete IP:port (no port-only fallback).
            // Chained/Tor managers resolve remotely, so a local lookup would only leak the name.
            if ((destination is DomainEndPoint domain) && resolveDomains)
            {
                IPAddress[] addresses;
                try
                {
                    addresses = await (resolver is null ? System.Net.Dns.GetHostAddressesAsync(domain.Address, cancellationToken) : resolver(domain.Address, cancellationToken)).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    TryRememberNegativeUdpDestination(allowedRemotes, negativeKey);
                    return false;
                }

                int remembered = 0;
                for (int i = 0; i < addresses.Length; i++)
                {
                    IPEndPoint resolved = new IPEndPoint(addresses[i], domain.Port);
                    if (blockLocalDestinations && HttpProxyServer.IsLocalDestination(resolved))
                        continue;

                    if (TryRememberUdpDestination(allowedRemotes, resolved))
                        remembered++;
                }

                if (remembered == 0)
                {
                    // Do not record the bare domain key when nothing was allow-listed; that would make later datagrams skip the filter.
                    TryRememberNegativeUdpDestination(allowedRemotes, negativeKey);
                    return false;
                }

                // Domain key recorded so later datagrams skip the lookup; IPs are already in the allow-list for reply matching.
                TryRememberUdpDestination(allowedRemotes, destination);
                return true;
            }

            return TryRememberUdpDestination(allowedRemotes, destination);
        }

        static bool IsActiveNegativeUdpEntry(ConcurrentDictionary<string, long> allowedRemotes, string negativeKey)
        {
            if (!allowedRemotes.TryGetValue(negativeKey, out long expiresTick))
                return false;

            if ((expiresTick > 0) && (Environment.TickCount64 >= expiresTick))
            {
                allowedRemotes.TryRemove(negativeKey, out _);
                return false;
            }

            return true;
        }

        static bool TryRememberNegativeUdpDestination(ConcurrentDictionary<string, long> allowedRemotes, string negativeKey)
        {
            if ((allowedRemotes is null) || (negativeKey is null))
                return false;

            if (allowedRemotes.ContainsKey(negativeKey))
            {
                allowedRemotes[negativeKey] = Environment.TickCount64 + NegativeUdpResolveTtlMs;
                return true;
            }

            if (allowedRemotes.Count >= MaxUdpAllowedRemotes)
                return false;

            allowedRemotes[negativeKey] = Environment.TickCount64 + NegativeUdpResolveTtlMs;
            return true;
        }

        static bool TryRememberUdpDestination(ConcurrentDictionary<string, long> allowedRemotes, string key)
        {
            if ((allowedRemotes is null) || (key is null))
                return false;

            if (allowedRemotes.ContainsKey(key))
                return true;

            if (allowedRemotes.Count >= MaxUdpAllowedRemotes)
                return false;

            allowedRemotes[key] = 0;
            return true;
        }

        internal static bool IsAllowedUdpSource(ConcurrentDictionary<string, long> allowedRemotes, EndPoint source)
        {
            if ((allowedRemotes is null) || (source is null))
                return false;

            string key = UdpPeerKey(source);
            if (key is null)
                return false;

            return allowedRemotes.ContainsKey(key);
        }

        // When names are resolved by the chained proxy the allow-list only holds the "domain:port" key, so a reply from the resolved IP can never match it.
        // Pin per domain:port destination (not per port alone) so two DNS names on port 53 cannot share one attacker-won pin.
        internal static bool IsAllowedUdpSource(ConcurrentDictionary<string, long> allowedRemotes, EndPoint source, ConcurrentDictionary<string, IPEndPoint>? pinnedDomainReplies)
        {
            if (IsAllowedUdpSource(allowedRemotes, source))
                return true;

            if ((pinnedDomainReplies is null) || (allowedRemotes is null) || (source is not IPEndPoint sourceIp))
                return false;

            IPAddress address = sourceIp.Address.IsIPv4MappedToIPv6 ? sourceIp.Address.MapToIPv4() : sourceIp.Address;
            IPEndPoint candidate = new IPEndPoint(address, sourceIp.Port);
            string suffix = ":" + sourceIp.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

            foreach (string key in allowedRemotes.Keys)
            {
                if (key.StartsWith('!'))
                    continue;

                if (!key.EndsWith(suffix, StringComparison.Ordinal) || IsIpPeerKey(key))
                    continue;

                if (pinnedDomainReplies.TryGetValue(key, out IPEndPoint? existing) && existing.Address.Equals(address) && (existing.Port == sourceIp.Port))
                    return true;
            }

            foreach (string key in allowedRemotes.Keys)
            {
                if (key.StartsWith('!'))
                    continue;

                if (!key.EndsWith(suffix, StringComparison.Ordinal) || IsIpPeerKey(key))
                    continue;

                IPEndPoint pinned = pinnedDomainReplies.GetOrAdd(key, candidate);
                if (pinned.Address.Equals(address) && (pinned.Port == sourceIp.Port))
                    return true;
            }

            return false;
        }

        static bool IsIpPeerKey(string key)
        {
            int colon = key.LastIndexOf(':');
            if (colon <= 0)
                return false;

            return IPAddress.TryParse(key.Substring(0, colon), out _);
        }

        static string? UdpPeerKey(EndPoint endPoint)
        {
            switch (endPoint)
            {
                case IPEndPoint ip:
                    IPAddress address = ip.Address.IsIPv4MappedToIPv6 ? ip.Address.MapToIPv4() : ip.Address;
                    return address.ToString() + ":" + ip.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

                case DomainEndPoint domain:
                    return domain.Address.ToLowerInvariant() + ":" + domain.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

                default:
                    return endPoint.ToString();
            }
        }

        #endregion

        #region static

        internal static async Task<EndPoint> ReadEndPointAsync(Stream s, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[2];

            await s.ReadExactlyAsync(buffer, 0, 1, cancellationToken);
            SocksAddressType addressType = (SocksAddressType)buffer[0];

            switch (addressType)
            {
                case SocksAddressType.IPv4Address:
                    {
                        byte[] addressBytes = new byte[4];
                        await s.ReadExactlyAsync(addressBytes, 0, 4, cancellationToken);
                        await s.ReadExactlyAsync(buffer, 0, 2, cancellationToken);
                        Array.Reverse(buffer, 0, 2);

                        return new IPEndPoint(new IPAddress(addressBytes), BitConverter.ToUInt16(buffer, 0));
                    }

                case SocksAddressType.IPv6Address:
                    {
                        byte[] addressBytes = new byte[16];
                        await s.ReadExactlyAsync(addressBytes, 0, 16, cancellationToken);
                        await s.ReadExactlyAsync(buffer, 0, 2, cancellationToken);
                        Array.Reverse(buffer, 0, 2);

                        return new IPEndPoint(new IPAddress(addressBytes), BitConverter.ToUInt16(buffer, 0));
                    }

                case SocksAddressType.DomainName:
                    {
                        await s.ReadExactlyAsync(buffer, 0, 1, cancellationToken);
                        byte[] addressBytes = new byte[buffer[0]];
                        await s.ReadExactlyAsync(addressBytes, 0, addressBytes.Length, cancellationToken);
                        string domain = DecodeAsciiDomainName(addressBytes);

                        await s.ReadExactlyAsync(buffer, 0, 2, cancellationToken);
                        Array.Reverse(buffer, 0, 2);

                        if (IPAddress.TryParse(domain, out IPAddress? address)) //some socks clients send ip address with domain address type
                            return new IPEndPoint(address, BitConverter.ToUInt16(buffer, 0));
                        else
                            return new DomainEndPoint(domain, BitConverter.ToUInt16(buffer, 0));
                    }

                default:
                    throw new NotSupportedException();
            }
        }

        internal static async Task WriteEndPointAsync(EndPoint endPoint, Stream s, CancellationToken cancellationToken)
        {
            SocksAddressType addressType;
            byte[] address;
            ushort port;

            switch (endPoint.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    {
                        addressType = SocksAddressType.IPv4Address;

                        IPEndPoint ep = (endPoint as IPEndPoint)!;
                        address = ep.Address.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                case AddressFamily.InterNetworkV6:
                    {
                        addressType = SocksAddressType.IPv6Address;

                        IPEndPoint ep = (endPoint as IPEndPoint)!;
                        address = ep.Address.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                case AddressFamily.Unspecified:
                    {
                        addressType = SocksAddressType.DomainName;

                        DomainEndPoint? ep = endPoint as DomainEndPoint;
                        if (ep == null)
                            throw new NotSupportedException("Address Family not supported.");

                        address = ep.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                default:
                    throw new NotSupportedException("Address Family not supported.");
            }

            byte[] portBytes = BitConverter.GetBytes(port);
            Array.Reverse(portBytes);

            await s.WriteAsync(new byte[] { (byte)addressType }, cancellationToken);
            await s.WriteAsync(address, cancellationToken);
            await s.WriteAsync(portBytes.AsMemory(0, 2), cancellationToken);
        }

        // SOCKS domain names are DNS labels and must be 7-bit ASCII (RFC 1928).
        internal static string DecodeAsciiDomainName(byte[] addressBytes)
        {
            if (addressBytes is null)
                throw new ArgumentNullException(nameof(addressBytes));

            if (addressBytes.Length == 0)
                throw new SocksProxyException("SOCKS domain name must not be empty.");

            for (int i = 0; i < addressBytes.Length; i++)
            {
                if (addressBytes[i] > 0x7F)
                    throw new SocksProxyException("SOCKS domain name must be ASCII.");
            }

            return Encoding.ASCII.GetString(addressBytes);
        }

        internal static bool IsMalformedUdpDatagram(Exception exception)
        {
            return (exception is SocksProxyException)
                || (exception is NotSupportedException)
                || (exception is FormatException)
                || (exception is ArgumentException)
                || (exception is DnsClientException);
        }

        internal static bool IsDroppedUdpDatagram(Exception exception)
        {
            return (exception is SocketException) || (exception is NotImplementedException) || IsMalformedUdpDatagram(exception);
        }

        internal static bool IsUnspecifiedAddress(IPAddress address)
        {
            return (address != null) && (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any));
        }

        internal static IPEndPoint ReachableUdpAssociateEndPoint(EndPoint clientFacingEndPoint, EndPoint boundEndPoint)
        {
            IPEndPoint bound = boundEndPoint as IPEndPoint;
            if (bound == null)
                return new IPEndPoint(IPAddress.Loopback, 0);

            if (!IsUnspecifiedAddress(bound.Address))
                return bound;

            IPEndPoint facing = clientFacingEndPoint as IPEndPoint;
            if ((facing != null) && !IsUnspecifiedAddress(facing.Address) && (facing.AddressFamily == bound.AddressFamily))
                return new IPEndPoint(facing.Address, bound.Port);

            IPAddress fallback = bound.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            return new IPEndPoint(fallback, bound.Port);
        }

        internal static EndPoint ReplaceUnreachableBindEndPoint(EndPoint bindEndPoint, EndPoint tcpRemoteEndPoint)
        {
            IPEndPoint bind = bindEndPoint as IPEndPoint;
            IPEndPoint remote = tcpRemoteEndPoint as IPEndPoint;

            if ((bind == null) || (remote == null) || !IsUnspecifiedAddress(bind.Address) || (bind.AddressFamily != remote.AddressFamily))
                return bindEndPoint;

            return new IPEndPoint(remote.Address, bind.Port);
        }

        #endregion

        #region properties

        public IPEndPoint LocalEndPoint
        { get { return _localEP; } }

        // Maximum concurrent sessions accepted from one remote source (IPv6 sources are grouped by /64). Applies to connections accepted after the value is set.
        public int MaxSessionsPerSource
        {
            get { return _sourceLimiter.MaxSessionsPerSource; }
            set { _sourceLimiter.MaxSessionsPerSource = value; }
        }

        // Applies to UDP ASSOCIATE sessions accepted after the value is set.
        public TimeSpan UdpAssociateIdleTimeout
        {
            get { return _udpAssociateIdleTimeout; }
            set
            {
                if (value <= TimeSpan.Zero)
                    throw new ArgumentOutOfRangeException(nameof(value));

                _udpAssociateIdleTimeout = value;
            }
        }

        #endregion

        class ProxyServerSession : IDisposable
        {
            #region events

            public event EventHandler? Disposed;

            #endregion

            #region variables

            readonly Socket _localSocket;
            readonly IPEndPoint _proxyLocalEP;
            readonly IProxyServerConnectionManager _connectionManager;
            readonly IProxyServerAuthenticationManager? _authenticationManager;
            readonly bool _blockLocalDestinations;
            readonly TimeSpan _udpAssociateIdleTimeout;

            Socket? _remoteSocket;
            IProxyServerBindHandler? _bindHandler;
            Socket? _udpRelaySocket;

            #endregion

            #region constructor

            public ProxyServerSession(Socket localSocket, IPEndPoint proxyLocalEP, IProxyServerConnectionManager connectionManager, IProxyServerAuthenticationManager? authenticationManager, bool allowLocalDestinations = false, TimeSpan? udpAssociateIdleTimeout = null)
            {
                _udpAssociateIdleTimeout = udpAssociateIdleTimeout ?? DefaultUdpAssociateIdleTimeout;
                _localSocket = localSocket;
                _proxyLocalEP = proxyLocalEP;
                _connectionManager = connectionManager;
                _authenticationManager = authenticationManager;
                _blockLocalDestinations = HttpProxyServer.ShouldBlockLocalDestinations(connectionManager, allowLocalDestinations);
            }

            #endregion

            #region IDisposable

            bool _disposed;
            readonly Lock _disposeLock = new Lock();

            public void Dispose()
            {
                Dispose(true);
            }

            protected virtual void Dispose(bool disposing)
            {
                lock (_disposeLock)
                {
                    if (_disposed)
                        return;

                    if (disposing)
                    {
                        _localSocket?.Dispose();
                        _remoteSocket?.Dispose();
                        _bindHandler?.Dispose();
                        _udpRelaySocket?.Dispose();
                    }

                    _disposed = true;
                    Disposed?.Invoke(this, EventArgs.Empty);
                }
            }

            #endregion

            #region private

            // Dispose can run while a connect or accept is still in flight (the client hung up or the server shut down); the socket that call then returns would
            // never be disposed, so it is closed here instead of being stored.
            private void AssignRemoteSocket(Socket socket)
            {
                if (!HttpProxyServer.TryAssignSocket(_disposeLock, ref _disposed, ref _remoteSocket, socket))
                    throw new ObjectDisposedException(nameof(ProxyServerSession));
            }

            private void AssignBindHandler(IProxyServerBindHandler handler)
            {
                lock (_disposeLock)
                {
                    if (!_disposed)
                    {
                        _bindHandler = handler;
                        return;
                    }
                }

                handler?.Dispose();
                throw new ObjectDisposedException(nameof(ProxyServerSession));
            }

            private void AssignUdpRelaySocket(Socket socket)
            {
                if (!HttpProxyServer.TryAssignSocket(_disposeLock, ref _disposed, ref _udpRelaySocket, socket))
                    throw new ObjectDisposedException(nameof(ProxyServerSession));
            }

            private async Task CopyToAsync(IProxyServerUdpAssociateHandler src, IProxyServerUdpAssociateHandler dst)
            {
                await CopyUdpAsync(src, dst, null, null);
            }

            // When allowedRemotes is set, client→remote traffic records destinations and remote→client
            // traffic is dropped unless the source was previously recorded (or matches by port for domains).
            private async Task CopyUdpAsync(IProxyServerUdpAssociateHandler src, IProxyServerUdpAssociateHandler dst, ConcurrentDictionary<string, long>? allowedRemotes, bool? recordDestinations, IdleWatchdog? idleWatchdog = null, ConcurrentDictionary<string, IPEndPoint>? pinnedDomainReplies = null)
            {
                try
                {
                    byte[] buffer = new byte[64 * 1024];

                    while (true)
                    {
                        SocketReceiveFromResult result;

                        try
                        {
                            result = await src.ReceiveFromAsync(buffer, idleWatchdog?.Token ?? CancellationToken.None);
                        }
                        catch (Exception ex) when (IsMalformedUdpDatagram(ex))
                        {
                            continue;
                        }

                        // Match CONNECT: when chaining to another proxy, refuse loopback/private/metadata UDP destinations.
                        if (_blockLocalDestinations && HttpProxyServer.IsLocalDestination(result.RemoteEndPoint))
                            continue;

                                        if (allowedRemotes is not null)
                                        {
                                            if (recordDestinations == true)
                                            {
                                                // Resolve locally when the connection manager or the UDP handler (e.g. mixed-LB filter) resolves names,
                                                // so reply allow-lists hold concrete IP:port entries instead of falling back to a port-only pin.
                                                bool resolveDomains = _connectionManager.ResolvesDestinationsLocally || (dst.ResolvesDomainDestinationsLocally);
                                                if (!await RememberUdpDestinationAsync(allowedRemotes, result.RemoteEndPoint, resolveDomains, blockLocalDestinations: _blockLocalDestinations))
                                                    continue;
                                            }
                                            else if (!IsAllowedUdpSource(allowedRemotes, result.RemoteEndPoint, pinnedDomainReplies))
                                                continue;
                                        }

                        idleWatchdog?.Touch();

                        try
                        {
                            await dst.SendToAsync(new ArraySegment<byte>(buffer, 0, result.ReceivedBytes), result.RemoteEndPoint);
                        }
                        catch (Exception ex) when (IsDroppedUdpDatagram(ex))
                        {
                            // DNS failure, an address the socket cannot send, or a malformed datagram: drop this datagram only.
                        }
                    }
                }
                finally
                {
                    Dispose();
                }
            }

            #endregion

            #region public

            public async Task StartAsync()
            {
                bool dontDispose = false;

                try
                {
                    NetworkStream localNetworkStream = new NetworkStream(_localSocket);
                    Stream localStream = new WriteBufferedStream(localNetworkStream, 512);

                    #region authenticate

                    SocksProxyNegotiationRequest negotiationRequest = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return SocksProxyNegotiationRequest.ReadRequestAsync(localStream, cancellationToken1);
                    }, CLIENT_WAIT_TIMEOUT);

                    if (!negotiationRequest.IsVersionSupported)
                    {
                        await new SocksProxyNegotiationReply(SocksProxyAuthenticationMethod.NoAcceptableMethods).WriteToAsync(localStream);
                        await localStream.FlushAsync();
                        return;
                    }

                    //match method and authenticate
                    bool methodMatched = false;
                    SocksProxyAuthenticationMethod serverMethod = _authenticationManager == null ? SocksProxyAuthenticationMethod.NoAuthenticationRequired : SocksProxyAuthenticationMethod.UsernamePassword;
                    string? username = null;

                    foreach (SocksProxyAuthenticationMethod method in negotiationRequest.Methods)
                    {
                        if (method == serverMethod)
                        {
                            //method matches
                            await new SocksProxyNegotiationReply(method).WriteToAsync(localStream);
                            await localStream.FlushAsync();

                            switch (serverMethod)
                            {
                                case SocksProxyAuthenticationMethod.NoAuthenticationRequired:
                                    methodMatched = true;
                                    break;

                                case SocksProxyAuthenticationMethod.UsernamePassword:
                                    //read method version

                                    SocksProxyAuthenticationRequest authenticationRequest = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                                    {
                                        return SocksProxyAuthenticationRequest.ReadRequestAsync(localStream, cancellationToken1);
                                    }, CLIENT_WAIT_TIMEOUT);

                                    if (!authenticationRequest.IsVersionSupported)
                                    {
                                        await new SocksProxyAuthenticationReply(SocksProxyAuthenticationStatus.Failure).WriteToAsync(localStream);
                                        await localStream.FlushAsync();
                                        return;
                                    }

                                    IPAddress? clientAddress = (_localSocket.RemoteEndPoint as IPEndPoint)?.Address;
                                    if (!await _authenticationManager!.AuthenticateAsync(authenticationRequest.Username, authenticationRequest.Password, clientAddress))
                                    {
                                        await new SocksProxyAuthenticationReply(SocksProxyAuthenticationStatus.Failure).WriteToAsync(localStream);
                                        await localStream.FlushAsync();
                                        return;
                                    }

                                    await new SocksProxyAuthenticationReply(SocksProxyAuthenticationStatus.Success).WriteToAsync(localStream);
                                    await localStream.FlushAsync();
                                    methodMatched = true;
                                    username = authenticationRequest.Username;
                                    break;
                            }

                            break;
                        }
                    }

                    if (!methodMatched)
                    {
                        //no method matched
                        await new SocksProxyNegotiationReply(SocksProxyAuthenticationMethod.NoAcceptableMethods).WriteToAsync(localStream);
                        await localStream.FlushAsync();
                        return;
                    }

                    #endregion

                    #region process request

                    //read request
                    SocksProxyRequest request = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return SocksProxyRequest.ReadRequestAsync(localStream, cancellationToken1);
                    }, CLIENT_WAIT_TIMEOUT);

                    if (!request.IsVersionSupported)
                    {
                        await new SocksProxyReply(SocksProxyReplyCode.GeneralSocksServerFailure).WriteToAsync(localStream);
                        await localStream.FlushAsync();
                        return;
                    }

                    if (request.DestinationEndPoint is null)
                    {
                        await new SocksProxyReply(SocksProxyReplyCode.AddressTypeNotSupported).WriteToAsync(localStream);
                        await localStream.FlushAsync();
                        return;
                    }

                    //process command
                    SocksProxyReplyCode reply;
                    EndPoint bindEP;

                    switch (request.Command)
                    {
                        case SocksProxyRequestCommand.Connect:
                            {
                                try
                                {
                                    Socket connectedSocket;
                                    try
                                    {
                                        // Use the listener endpoint (not the accepted socket address) so Any/:: listeners still reject loopback self-connects.
                                        // Connect tries every non-self A/AAAA when the manager resolves locally.
                                        (connectedSocket, _) = await HttpProxyServer.ConnectDestinationNotSelfAsync(request.DestinationEndPoint, _proxyLocalEP, _connectionManager, username, _blockLocalDestinations);
                                    }
                                    catch (HttpProxyServerException)
                                    {
                                        throw new SocksProxyException("CONNECT destination is not allowed.", SocksProxyReplyCode.ConnectionNotAllowedByRuleset);
                                    }

                                    AssignRemoteSocket(connectedSocket);

                                    reply = SocksProxyReplyCode.Succeeded;
                                    bindEP = connectedSocket.LocalEndPoint!;
                                }
                                catch (SocksProxyException ex)
                                {
                                    reply = ex.ReplyCode;
                                    bindEP = new IPEndPoint(IPAddress.Any, 0);
                                }
                                catch (SocketException ex)
                                {
                                    switch (ex.SocketErrorCode)
                                    {
                                        case SocketError.NetworkUnreachable:
                                            reply = SocksProxyReplyCode.NetworkUnreachable;
                                            break;

                                        case SocketError.HostUnreachable:
                                            reply = SocksProxyReplyCode.HostUnreachable;
                                            break;

                                        case SocketError.ConnectionRefused:
                                            reply = SocksProxyReplyCode.ConnectionRefused;
                                            break;

                                        default:
                                            reply = SocksProxyReplyCode.GeneralSocksServerFailure;
                                            break;
                                    }

                                    bindEP = new IPEndPoint(IPAddress.Any, 0);
                                }
                            }
                            break;

                        case SocksProxyRequestCommand.Bind:
                            {
                                IPAddress preferBind = (_localSocket.LocalEndPoint as IPEndPoint)?.Address;
                                // managers that cannot honour the preference (interface-bound, chained, ...) ignore it
                                IProxyServerBindHandler bindHandler = await _connectionManager.GetBindHandlerAsync(request.DestinationEndPoint.AddressFamily, preferBind);
                                AssignBindHandler(bindHandler);

                                _bindHandler.SetExpectedRemoteEndPoint(request.DestinationEndPoint);

                                reply = _bindHandler.ReplyCode;
                                bindEP = _bindHandler.ProxyLocalEndPoint;
                            }
                            break;

                        case SocksProxyRequestCommand.UdpAssociate:
                            {
                                switch (_localSocket.LocalEndPoint!.AddressFamily)
                                {
                                    case AddressFamily.InterNetwork:
                                    case AddressFamily.InterNetworkV6:
                                        IPEndPoint localEP = new IPEndPoint((_localSocket.LocalEndPoint as IPEndPoint)!.Address, 0);

                                        Socket udpRelay = new Socket(localEP.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                                        try
                                        {
                                            udpRelay.Bind(localEP);
                                        }
                                        catch
                                        {
                                            udpRelay.Dispose();
                                            throw;
                                        }

                                        AssignUdpRelaySocket(udpRelay);

                                        reply = SocksProxyReplyCode.Succeeded;
                                        bindEP = ReachableUdpAssociateEndPoint(_localSocket.LocalEndPoint, _udpRelaySocket!.LocalEndPoint);
                                        break;

                                    default:
                                        reply = SocksProxyReplyCode.AddressTypeNotSupported;
                                        bindEP = new IPEndPoint(IPAddress.Any, 0);
                                        break;
                                }
                            }
                            break;

                        default:
                            reply = SocksProxyReplyCode.CommandNotSupported;
                            bindEP = new IPEndPoint(IPAddress.Any, 0);
                            break;
                    }

                    //send response
                    await new SocksProxyReply(reply, bindEP).WriteToAsync(localStream);
                    await localStream.FlushAsync();

                    if (reply != SocksProxyReplyCode.Succeeded)
                        return; //nothing to do further

                    //final command process
                    switch (request.Command)
                    {
                        case SocksProxyRequestCommand.Connect:
                            {
                                _ = _localSocket.PipeToAsync(_remoteSocket!, 64 * 1024, HttpProxyServer.ForwardBodyIdleTimeout).ContinueWith(delegate (Task prevTask) { Dispose(); });
                                dontDispose = true;
                            }
                            break;

                        case SocksProxyRequestCommand.Bind:
                            {
                                try
                                {
                                    AssignRemoteSocket(await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                                    {
                                        return _bindHandler!.AcceptAsync(cancellationToken1);
                                    }, CLIENT_WAIT_TIMEOUT));
                                }
                                catch (SocksProxyException ex)
                                {
                                    //send second reply
                                    await new SocksProxyReply(ex.ReplyCode, _bindHandler!.ProxyLocalEndPoint).WriteToAsync(localStream);
                                    await localStream.FlushAsync();
                                }
                                catch
                                {
                                    //send second reply
                                    await new SocksProxyReply(SocksProxyReplyCode.GeneralSocksServerFailure, _bindHandler!.ProxyLocalEndPoint).WriteToAsync(localStream);
                                    await localStream.FlushAsync();
                                }

                                if (_remoteSocket != null)
                                {
                                    _bindHandler!.Dispose();

                                    //send second reply
                                    await new SocksProxyReply(SocksProxyReplyCode.Succeeded, _bindHandler.ProxyRemoteEndPoint!).WriteToAsync(localStream);
                                    await localStream.FlushAsync();

                                    _ = _localSocket.PipeToAsync(_remoteSocket, 64 * 1024, HttpProxyServer.ForwardBodyIdleTimeout).ContinueWith(delegate (Task prevTask) { Dispose(); });
                                    dontDispose = true;
                                }
                            }
                            break;

                        case SocksProxyRequestCommand.UdpAssociate:
                            {
                                EndPoint localEP;

                                switch (_localSocket.LocalEndPoint!.AddressFamily)
                                {
                                    case AddressFamily.InterNetwork:
                                        localEP = new IPEndPoint(IPAddress.Any, 0);
                                        break;

                                    case AddressFamily.InterNetworkV6:
                                        localEP = new IPEndPoint(IPAddress.IPv6Any, 0);
                                        break;

                                    default:
                                        throw new NotSupportedException();
                                }

                                using (IProxyServerUdpAssociateHandler udpRemoteHandler = await _connectionManager.GetUdpAssociateHandlerAsync(localEP))
                                {
                                    IPEndPoint clientRemote = (_localSocket.RemoteEndPoint as IPEndPoint)!;
                                    int destinationPort = request.DestinationEndPoint switch
                                    {
                                        IPEndPoint ipEndPoint => ipEndPoint.Port,
                                        DomainEndPoint domainEndPoint => domainEndPoint.Port,
                                        _ => 0
                                    };

                                    // RFC 1928 §7: DST.PORT=0 means the client will send from an ephemeral port; pin that port from the TCP peer.
                                    if (destinationPort == 0)
                                        destinationPort = clientRemote.Port;

                                    using (IProxyServerUdpAssociateHandler udpLocalHandler = new SocksProxyUdpAssociateHandler(_localSocket, _udpRelaySocket, new IPEndPoint(clientRemote.Address, destinationPort)))
                                    {
                                        var allowedRemotes = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

                                        // One idle timer covers both directions: the session ends when no datagram is forwarded either way for the idle period.
                                        using (IdleWatchdog idleWatchdog = new IdleWatchdog(_udpAssociateIdleTimeout))
                                        {
                                            // Port-only reply pinning is only needed when names stay unresolved end-to-end (chained/Tor). A mixed load balancer
                                            // may wrap a locally resolving child; that handler reports ResolvesDomainDestinationsLocally and allow-lists IPs instead.
                                            bool udpResolvesLocally = _connectionManager.ResolvesDestinationsLocally || udpRemoteHandler.ResolvesDomainDestinationsLocally;
                                            var pinnedDomainReplies = udpResolvesLocally ? null : new ConcurrentDictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

                                            _ = CopyUdpAsync(udpRemoteHandler, udpLocalHandler, allowedRemotes, recordDestinations: false, idleWatchdog, pinnedDomainReplies);
                                            await CopyUdpAsync(udpLocalHandler, udpRemoteHandler, allowedRemotes, recordDestinations: true, idleWatchdog);
                                        }
                                    }
                                }
                            }
                            break;
                    }

                    #endregion
                }
                finally
                {
                    if (!dontDispose)
                        Dispose();
                }
            }

            #endregion
        }
    }
}
