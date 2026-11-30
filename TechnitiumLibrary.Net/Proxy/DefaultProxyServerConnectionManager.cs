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
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public class DefaultProxyServerConnectionManager : IProxyServerConnectionManager
    {
        #region variables

        protected const int SOL_SOCKET = 1;
        protected const int SO_BINDTODEVICE = 25;

        internal int ConnectTimeoutMilliseconds = NetProxy.DefaultConnectTimeoutMilliseconds;

        #endregion

        #region public

        public virtual Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            // A black-holed destination must not leave ConnectAsync pending until the OS gives up (same bound as NetProxy).
            return NetProxy.GetTcpConnectionAsync(remoteEP, ConnectTimeoutMilliseconds, cancellationToken);
        }

        public virtual Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
        {
            return GetBindHandlerAsync(family, preferLocalAddress: null);
        }

        // Prefer binding the BIND listener to the SOCKS control socket's address so a loopback-only
        // proxy does not open an ephemeral port on every interface.
        public virtual Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family, IPAddress preferLocalAddress)
        {
            IProxyServerBindHandler bindHandler = new BindHandler(family, preferLocalAddress);
            return Task.FromResult(bindHandler);
        }

        public virtual Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
        {
            IProxyServerUdpAssociateHandler udpHandler = new UdpSocketHandler(localEP);
            return Task.FromResult(udpHandler);
        }

        #endregion

        #region internal

        // A null expected endpoint, or an unspecified address (0.0.0.0 / ::), keeps the first connection.
        // Otherwise the address must match. A non-zero expected port must match; port 0 matches any port.
        internal static bool MatchBindPeer(IPEndPoint accepted, IPEndPoint expected)
        {
            if (expected == null)
                return true;

            if (IsUnspecifiedBindAddress(expected.Address))
                return true;

            if (accepted == null)
                return false;

            if (!BindAddressesMatch(accepted.Address, expected.Address))
                return false;

            if ((expected.Port != 0) && (accepted.Port != expected.Port))
                return false;

            return true;
        }

        // Empty or null means "keep the first peer" (unspecified). Otherwise any listed peer may match.
        internal static bool MatchesAnyExpectedBindPeer(IPEndPoint accepted, IPEndPoint[] expectedPeers)
        {
            if ((expectedPeers is null) || (expectedPeers.Length == 0))
                return true;

            for (int i = 0; i < expectedPeers.Length; i++)
            {
                if (MatchBindPeer(accepted, expectedPeers[i]))
                    return true;
            }

            return false;
        }

        // resolveDomains=false is for chained managers: the upstream proxy owns the DNS view, so a domain is not looked up locally (that would leak the name and
        // could disagree with the upstream) and yields an empty list, which keeps the first peer the upstream reports.
        internal static async Task<IPEndPoint[]> ResolveExpectedBindPeersAsync(EndPoint expected, CancellationToken cancellationToken = default, bool resolveDomains = true)
        {
            if (expected is null)
                return Array.Empty<IPEndPoint>();

            if (expected is IPEndPoint ip)
            {
                if (IsUnspecifiedBindAddress(ip.Address))
                    return Array.Empty<IPEndPoint>();

                return new IPEndPoint[] { ip };
            }

            if (expected is DomainEndPoint domain)
            {
                if (!resolveDomains)
                    return Array.Empty<IPEndPoint>();

                // Domain BIND destinations must resolve and match any of their addresses; do not accept an arbitrary first peer.
                // A multi-homed host may connect from any of its addresses, so keep every resolved address rather than the first.
                IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(domain.Address, cancellationToken);
                if (addresses.Length == 0)
                    throw new SocketException((int)SocketError.HostNotFound);

                IPEndPoint[] peers = new IPEndPoint[addresses.Length];
                for (int i = 0; i < addresses.Length; i++)
                    peers[i] = new IPEndPoint(addresses[i], domain.Port);

                return peers;
            }

            return Array.Empty<IPEndPoint>();
        }

        static bool IsUnspecifiedBindAddress(IPAddress address)
        {
            if (address == null)
                return true;

            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        // A dual-stack caller may pass an IPv4 address in its IPv4-mapped IPv6 form (::ffff:a.b.c.d); for an IPv4 bind it is the same address, so map it back instead of discarding it for the wildcard.
        internal static IPAddress ChooseBindAddress(IPAddress preferLocalAddress, AddressFamily family)
        {
            if ((preferLocalAddress is not null) && (family == AddressFamily.InterNetwork) && preferLocalAddress.IsIPv4MappedToIPv6)
                preferLocalAddress = preferLocalAddress.MapToIPv4();

            if ((preferLocalAddress is not null)
                && (preferLocalAddress.AddressFamily == family)
                && !IsUnspecifiedBindAddress(preferLocalAddress))
            {
                return preferLocalAddress;
            }

            return (family == AddressFamily.InterNetworkV6) ? IPAddress.IPv6Any : IPAddress.Any;
        }

        static bool BindAddressesMatch(IPAddress accepted, IPAddress expected)
        {
            if ((accepted == null) || (expected == null))
                return false;

            if (accepted.Equals(expected))
                return true;

            if (accepted.IsIPv4MappedToIPv6)
                accepted = accepted.MapToIPv4();

            if (expected.IsIPv4MappedToIPv6)
                expected = expected.MapToIPv4();

            return accepted.Equals(expected);
        }

        #endregion

        protected class BindHandler : IProxyServerBindHandler
        {
            #region variables

            const int BIND_BACKLOG = 16;

            readonly Socket _socket;

            readonly SocksProxyReplyCode _replyCode;
            readonly EndPoint _bindEP;

            EndPoint _remoteEP;
            EndPoint _expectedRemoteEP;

            #endregion

            #region constructor

            public BindHandler(AddressFamily family, IPAddress preferLocalAddress = null)
            {
                IPEndPoint localEP;
                NetworkInfo? networkInfo;

                switch (family)
                {
                    case AddressFamily.InterNetwork:
                        localEP = new IPEndPoint(ChooseBindAddress(preferLocalAddress, AddressFamily.InterNetwork), 0);
                        networkInfo = NetUtilities.GetDefaultIPv4NetworkInfo();
                        break;

                    case AddressFamily.InterNetworkV6:
                        localEP = new IPEndPoint(ChooseBindAddress(preferLocalAddress, AddressFamily.InterNetworkV6), 0);
                        networkInfo = NetUtilities.GetDefaultIPv6NetworkInfo();
                        break;

                    default:
                        _replyCode = SocksProxyReplyCode.AddressTypeNotSupported;
                        _bindEP = new IPEndPoint(IPAddress.Any, 0);
                        return;
                }

                if (networkInfo is null)
                {
                    _replyCode = SocksProxyReplyCode.NetworkUnreachable;
                    _bindEP = new IPEndPoint(IPAddress.Any, 0);
                }
                else
                {
                    _socket = new Socket(localEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    _socket.Bind(localEP);
                    _socket.Listen(BIND_BACKLOG);
                    _socket.NoDelay = true;

                    _replyCode = SocksProxyReplyCode.Succeeded;
                    IPAddress advertised = IsUnspecifiedBindAddress(localEP.Address) ? networkInfo.LocalIP : localEP.Address;
                    _bindEP = new IPEndPoint(advertised, (_socket.LocalEndPoint as IPEndPoint)!.Port);
                }
            }

            public BindHandler(IPEndPoint bindEP, byte[]? bindToInterfaceName = null)
            {
                switch (bindEP.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                    case AddressFamily.InterNetworkV6:
                        _socket = new Socket(bindEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                        if (bindToInterfaceName is not null)
                            _socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, bindToInterfaceName);

                        _socket.Bind(bindEP);
                        _socket.Listen(BIND_BACKLOG);
                        _socket.NoDelay = true;

                        _replyCode = SocksProxyReplyCode.Succeeded;
                        _bindEP = new IPEndPoint(bindEP.Address, (_socket.LocalEndPoint as IPEndPoint)!.Port);
                        break;

                    default:
                        _replyCode = SocksProxyReplyCode.AddressTypeNotSupported;
                        _bindEP = new IPEndPoint(IPAddress.Any, 0);
                        break;
                }
            }

            #endregion

            #region IDisposable

            bool _disposed;

            protected virtual void Dispose(bool disposing)
            {
                if (_disposed)
                    return;

                if (disposing)
                    _socket?.Dispose();

                _disposed = true;
            }

            public void Dispose()
            {
                Dispose(true);
            }

            #endregion

            #region public

            public void SetExpectedRemoteEndPoint(EndPoint expectedRemoteEndPoint)
            {
                _expectedRemoteEP = expectedRemoteEndPoint;
            }

            public async Task<Socket> AcceptAsync(CancellationToken cancellationToken = default)
            {
                IPEndPoint[] expectedPeers = await ResolveExpectedBindPeersAsync(_expectedRemoteEP, cancellationToken);

                using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(TimeSpan.FromMinutes(2));

                while (true)
                {
                    Socket remoteSocket = await _socket.AcceptAsync(deadline.Token);
                    _remoteEP = remoteSocket.RemoteEndPoint;

                    if (MatchesAnyExpectedBindPeer(remoteSocket.RemoteEndPoint as IPEndPoint, expectedPeers))
                        return remoteSocket;

                    try
                    {
                        remoteSocket.Dispose();
                    }
                    catch
                    { }
                }
            }

            #endregion

            #region properties

            public SocksProxyReplyCode ReplyCode
            { get { return _replyCode; } }

            public EndPoint? ProxyRemoteEndPoint
            { get { return _remoteEP; } }

            public EndPoint ProxyLocalEndPoint
            { get { return _bindEP; } }

            #endregion
        }

        protected class UdpSocketHandler : IProxyServerUdpAssociateHandler
        {
            #region variables

            readonly Socket _socket;
            readonly Dictionary<string, LinkedListNode<(string Key, EndPoint? Endpoint, long ExpiresTick)>> _resolvedDestinations = new Dictionary<string, LinkedListNode<(string Key, EndPoint? Endpoint, long ExpiresTick)>>(StringComparer.OrdinalIgnoreCase);
            readonly LinkedList<(string Key, EndPoint? Endpoint, long ExpiresTick)> _resolvedOrder = new LinkedList<(string Key, EndPoint? Endpoint, long ExpiresTick)>();
            const int MaxCachedDestinations = 256;
            const int NegativeResolveTtlMs = 30000;

            #endregion

            #region constructor

            public UdpSocketHandler(EndPoint bindEP, byte[]? bindToInterfaceName = null)
            {
                _socket = new Socket(bindEP.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                UdpSocketHelper.TryDisableConnectionReset(_socket);

                if (bindToInterfaceName is not null)
                    _socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, bindToInterfaceName);

                _socket.Bind(bindEP);
            }

            #endregion

            #region IDisposable

            bool _disposed;

            protected virtual void Dispose(bool disposing)
            {
                if (_disposed)
                    return;

                if (disposing)
                {
                    if (_socket != null)
                        _socket.Dispose();
                }

                _disposed = true;
            }

            public void Dispose()
            {
                Dispose(true);
            }

            #endregion

            #region public

            // Default manager resolves DomainEndPoint locally before SendTo.
            public bool ResolvesDomainDestinationsLocally
            { get { return true; } }

            public async Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                // Socket.SendTo does not implement DomainEndPoint. Resolve it to an address this socket can send (cached per handler).
                if (remoteEP is DomainEndPoint domain)
                {
                    string key = domain.Address + "#" + domain.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    EndPoint? cached = null;
                    bool hit = false;

                    lock (_resolvedDestinations)
                    {
                        if (_resolvedDestinations.TryGetValue(key, out LinkedListNode<(string Key, EndPoint? Endpoint, long ExpiresTick)>? node))
                        {
                            if ((node.Value.Endpoint is null) && (node.Value.ExpiresTick > 0) && (Environment.TickCount64 >= node.Value.ExpiresTick))
                            {
                                _resolvedOrder.Remove(node);
                                _resolvedDestinations.Remove(key);
                            }
                            else
                            {
                                hit = true;
                                cached = node.Value.Endpoint;
                                _resolvedOrder.Remove(node);
                                _resolvedOrder.AddFirst(node);
                            }
                        }
                    }

                    if (hit)
                    {
                        if (cached is null)
                            throw new SocketException((int)SocketError.HostNotFound);

                        remoteEP = cached;
                    }
                    else
                    {
                        try
                        {
                            remoteEP = await EndPointExtensions.ResolveUdpSendEndPointAsync(remoteEP, _socket.AddressFamily, cancellationToken);
                        }
                        catch (OperationCanceledException)
                        {
                            throw;
                        }
                        catch
                        {
                            CacheResolvedDestination(key, null);
                            throw;
                        }

                        CacheResolvedDestination(key, remoteEP);
                    }
                }

                return await _socket.SendToAsync(buffer, SocketFlags.None, remoteEP, cancellationToken);
            }

            void CacheResolvedDestination(string key, EndPoint? endpoint)
            {
                lock (_resolvedDestinations)
                {
                    if (_resolvedDestinations.ContainsKey(key))
                        return;

                    while (_resolvedDestinations.Count >= MaxCachedDestinations)
                    {
                        LinkedListNode<(string Key, EndPoint? Endpoint, long ExpiresTick)> last = _resolvedOrder.Last!;
                        _resolvedOrder.RemoveLast();
                        _resolvedDestinations.Remove(last.Value.Key);
                    }

                    long expires = (endpoint is null) ? Environment.TickCount64 + NegativeResolveTtlMs : 0;
                    _resolvedDestinations[key] = _resolvedOrder.AddFirst((key, endpoint, expires));
                }
            }

            public Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
            {
                return _socket.ReceiveFromAsync(buffer, SocketFlags.None, SocketExtensions.GetEndPointAnyFor(_socket.AddressFamily), cancellationToken).AsTask();
            }

            #endregion
        }
    }
}
