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
using System.Buffers;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public class UdpTunnelProxy : IDisposable
    {
        #region variables

        readonly IProxyServerUdpAssociateHandler? _proxyUdpHandler;
        readonly Socket? _remoteSocket;
        readonly EndPoint _remoteEP;

        readonly Socket _tunnelSocket;
        readonly IPEndPoint _tunnelLocalEP;

        EndPoint? _tunnelRemoteEP;
        IPEndPoint? _pinnedRemotePeer;
        volatile bool _sentOutbound;

        // A tunnel that forwards no datagram in either direction for this long is closed so it cannot hold its sockets and loops forever.
        internal static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromMinutes(5);

        readonly IdleWatchdog _idleWatchdog;

        #endregion

        #region constructor

        // The tunnel takes ownership of proxyUdpHandler: when construction fails it is disposed here so a failed tunnel does not leak the
        // UDP associate session (its TCP control connection and UDP socket) together with the idle watchdog timer.
        public UdpTunnelProxy(IProxyServerUdpAssociateHandler proxyUdpHandler, EndPoint remoteEP, TimeSpan? idleTimeout = null)
        {
            try
            {
                _idleWatchdog = new IdleWatchdog(idleTimeout ?? DefaultIdleTimeout);
                _proxyUdpHandler = proxyUdpHandler;
                _remoteEP = remoteEP;

                //start local tunnel socket
                _tunnelSocket = OpenTunnelSocket(remoteEP, null);
                _tunnelLocalEP = _tunnelSocket.LocalEndPoint as IPEndPoint;

                _ = Task.Factory.StartNew(PipeTunnelToProxy, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
            }
            catch
            {
                _idleWatchdog?.Dispose();
                _tunnelSocket?.Dispose();
                proxyUdpHandler?.Dispose();
                throw;
            }
        }

        // The tunnel takes ownership of remoteSocket: it is disposed when construction fails, as it is by Dispose.
        public UdpTunnelProxy(Socket remoteSocket, EndPoint remoteEP, TimeSpan? idleTimeout = null)
        {
            try
            {
                _idleWatchdog = new IdleWatchdog(idleTimeout ?? DefaultIdleTimeout);
                _remoteSocket = remoteSocket;
                _remoteEP = remoteEP;

                //start local tunnel socket
                _tunnelSocket = OpenTunnelSocket(remoteEP, remoteSocket);
                _tunnelLocalEP = _tunnelSocket.LocalEndPoint as IPEndPoint;

                _ = Task.Factory.StartNew(PipeTunnelToRemoteSocket, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
            }
            catch
            {
                _idleWatchdog?.Dispose();
                _tunnelSocket?.Dispose();
                remoteSocket?.Dispose();
                throw;
            }
        }

        #endregion

        #region IDisposable

        bool _disposed;

        public void Dispose()
        {
            if (_disposed)
                return;

            _idleWatchdog.Dispose();

            _tunnelSocket?.Dispose();

            _remoteSocket?.Dispose();

            _proxyUdpHandler?.Dispose();

            GC.SuppressFinalize(this);

            _disposed = true;
        }

        #endregion

        #region private

        private void PipeTunnelToProxy()
        {
            _ = CopyTunnelToProxyAsync();
            _ = CopyProxyToTunnelAsync();
        }

        private async Task CopyTunnelToProxyAsync()
        {
            if (_proxyUdpHandler is null)
                throw new InvalidOperationException();

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                EndPoint anyEP = SocketExtensions.GetEndPointAnyFor(_tunnelSocket.AddressFamily);

                while (true)
                {
                    SocketReceiveFromResult result = await _tunnelSocket.ReceiveFromAsync(buffer, SocketFlags.None, anyEP, _idleWatchdog.Token);

                    if (!TryPinTunnelRemote(result.RemoteEndPoint))
                        continue;

                    _idleWatchdog.Touch();
                    _sentOutbound = true;
                    await _proxyUdpHandler.SendToAsync(new ArraySegment<byte>(buffer, 0, result.ReceivedBytes), _remoteEP, _idleWatchdog.Token);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                Dispose();
            }
        }

        private async Task CopyProxyToTunnelAsync()
        {
            if (_proxyUdpHandler is null)
                throw new InvalidOperationException();

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                while (true)
                {
                    SocketReceiveFromResult result = await _proxyUdpHandler.ReceiveFromAsync(buffer, _idleWatchdog.Token);

                    if (!MatchesRemotePeer(result.RemoteEndPoint))
                        continue;

                    if (_tunnelRemoteEP is not null)
                    {
                        _idleWatchdog.Touch();
                        await _tunnelSocket.SendToAsync(new ArraySegment<byte>(buffer, 0, result.ReceivedBytes), SocketFlags.None, _tunnelRemoteEP);
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                Dispose();
            }
        }

        private void PipeTunnelToRemoteSocket()
        {
            _ = CopyTunnelToRemoteSocketAsync();
            _ = CopyRemoteSocketToTunnelAsync();
        }

        private async Task CopyTunnelToRemoteSocketAsync()
        {
            if (_remoteSocket is null)
                throw new InvalidOperationException();

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);

            try
            {
                EndPoint anyEP = SocketExtensions.GetEndPointAnyFor(_tunnelSocket.AddressFamily);

                while (true)
                {
                    SocketReceiveFromResult result = await _tunnelSocket.ReceiveFromAsync(buffer, SocketFlags.None, anyEP, _idleWatchdog.Token);

                    if (!TryPinTunnelRemote(result.RemoteEndPoint))
                        continue;

                    _idleWatchdog.Touch();
                    _sentOutbound = true;
                    await _remoteSocket.SendToAsync(new ArraySegment<byte>(buffer, 0, result.ReceivedBytes), _remoteEP);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                Dispose();
            }
        }

        private async Task CopyRemoteSocketToTunnelAsync()
        {
            if (_remoteSocket is null)
                throw new InvalidOperationException();

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                EndPoint anyEP = SocketExtensions.GetEndPointAnyFor(_remoteSocket.AddressFamily);

                while (true)
                {
                    SocketReceiveFromResult result = await _remoteSocket.ReceiveFromAsync(buffer, SocketFlags.None, anyEP, _idleWatchdog.Token);

                    if (!MatchesRemotePeer(result.RemoteEndPoint))
                        continue;

                    if (_tunnelRemoteEP is not null)
                    {
                        _idleWatchdog.Touch();
                        await _tunnelSocket.SendToAsync(new ArraySegment<byte>(buffer, 0, result.ReceivedBytes), SocketFlags.None, _tunnelRemoteEP);
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                Dispose();
            }
        }

        #endregion

        internal static AddressFamily TunnelFamily(EndPoint remoteEP, Socket remoteSocket)
        {
            if ((remoteEP != null) && (remoteEP.AddressFamily == AddressFamily.InterNetworkV6))
                return AddressFamily.InterNetworkV6;

            if (((remoteEP == null) || (remoteEP.AddressFamily == AddressFamily.Unspecified)) && (remoteSocket != null) && (remoteSocket.AddressFamily == AddressFamily.InterNetworkV6))
                return AddressFamily.InterNetworkV6;

            return AddressFamily.InterNetwork;
        }

        // Negatively cached peers after an ownership refusal so a local flooder cannot force a UDP-table scan per datagram.
        readonly Dictionary<string, long> _deniedTunnelPeers = new Dictionary<string, long>(StringComparer.Ordinal);
        const int MaxDeniedTunnelPeers = 32;
        // Unknown-ownership fail-open window is per peer so one source cannot prime the timer for another.
        IPEndPoint? _ownershipUnknownPeer;
        long _ownershipUnknownSinceTick;

        // Pin the first local tunnel peer so another process cannot hijack the return path.
        // Only loopback peers are eligible; when ownership is known false (Windows UDP PID lookup), refuse the pin.
        // Ownership is checked only on the pin attempt so every later datagram does not re-enumerate the UDP table.
        bool TryPinTunnelRemote(EndPoint remoteEndPoint)
        {
            if (remoteEndPoint is null)
                return false;

            if (remoteEndPoint is not IPEndPoint ipPeer || !IPAddress.IsLoopback(ipPeer.Address))
                return false;

            EndPoint current = _tunnelRemoteEP;
            if (current is null)
            {
                string denyKey = ipPeer.Address + "#" + ipPeer.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                if (_deniedTunnelPeers.TryGetValue(denyKey, out long deniedUntil) && (deniedUntil > Environment.TickCount64))
                    return false;

                bool? owned = TunnelProxy.UdpPeerOwnedByCurrentProcess(ipPeer);
                if (owned == false)
                {
                    if (_deniedTunnelPeers.Count >= MaxDeniedTunnelPeers)
                        _deniedTunnelPeers.Clear();

                    _deniedTunnelPeers[denyKey] = Environment.TickCount64 + 500;
                    _ownershipUnknownPeer = null;
                    _ownershipUnknownSinceTick = 0;
                    return false;
                }

                if (owned == true)
                {
                    _ownershipUnknownPeer = null;
                    _ownershipUnknownSinceTick = 0;
                    _tunnelRemoteEP = remoteEndPoint;
                    return true;
                }

                // owned == null: row missing or lookup unavailable.
                // On Windows, do not pin yet (closes the close-before-scan and dual-stack miss races); after 1s of unknowns
                // for this same peer fail open so a broken UDP table cannot wedge the tunnel. Off Windows, pin as before.
                if (OperatingSystem.IsWindows())
                {
                    long now = Environment.TickCount64;
                    if ((_ownershipUnknownPeer is null) || !IsExpectedRemote(_ownershipUnknownPeer, ipPeer))
                    {
                        _ownershipUnknownPeer = new IPEndPoint(ipPeer.Address, ipPeer.Port);
                        _ownershipUnknownSinceTick = now;
                        return false;
                    }

                    if ((now - _ownershipUnknownSinceTick) < 1000)
                        return false;
                }

                _ownershipUnknownPeer = null;
                _ownershipUnknownSinceTick = 0;
                _tunnelRemoteEP = remoteEndPoint;
                return true;
            }

            return IsExpectedRemote(current, remoteEndPoint);
        }

        // Domain remotes pin the first IP:port peer so an Internet host cannot inject by matching port alone.
        // The pin is only taken after a datagram has been sent out, so an unsolicited datagram cannot claim it first.
        bool MatchesRemotePeer(EndPoint actual)
        {
            if (actual is null)
                return false;

            if (_remoteEP is DomainEndPoint domain)
            {
                if (actual is not IPEndPoint actualIp)
                    return false;

                IPEndPoint? pinned = _pinnedRemotePeer;
                bool matched = TryPinDomainRemotePeer(ref pinned, domain, actualIp, _sentOutbound);
                _pinnedRemotePeer = pinned;
                return matched;
            }

            return IsExpectedRemote(_remoteEP, actual);
        }

        internal static bool IsExpectedRemote(EndPoint expected, EndPoint actual)
        {
            if ((expected == null) || (actual == null))
                return false;

            if ((expected is IPEndPoint expectedIp) && (actual is IPEndPoint actualIp))
                return (expectedIp.Port == actualIp.Port) && expectedIp.Address.Equals(actualIp.Address);

            // Domain vs IP without pin state cannot be compared safely; callers use MatchesRemotePeer.
            if ((expected is DomainEndPoint) || (actual is DomainEndPoint))
                return false;

            return expected.Equals(actual);
        }

        // The first matching-port peer pins once outbound traffic has been sent; later peers must match the pinned IP:port.
        internal static bool TryPinDomainRemotePeer(ref IPEndPoint? pinned, DomainEndPoint expected, IPEndPoint actual, bool outboundSent = true)
        {
            if ((expected is null) || (actual is null))
                return false;

            if ((expected.Port != 0) && (expected.Port != actual.Port))
                return false;

            if (pinned is null)
            {
                if (!outboundSent)
                    return false;

                pinned = new IPEndPoint(actual.Address, actual.Port);
                return true;
            }

            return IsExpectedRemote(pinned, actual);
        }

        internal static Socket OpenTunnelSocket(EndPoint remoteEP, Socket remoteSocket)
        {
            AddressFamily family = TunnelFamily(remoteEP, remoteSocket);
            IPAddress loopback = family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            Socket socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);

            try
            {
                UdpSocketHelper.TryDisableConnectionReset(socket);
                socket.Bind(new IPEndPoint(loopback, 0));
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        #region properties

        public EndPoint RemoteEndPoint
        { get { return _remoteEP; } }

        public IPEndPoint TunnelEndPoint
        { get { return _tunnelLocalEP; } }

        public bool IsBroken
        { get { return _disposed; } }

        #endregion
    }
}
