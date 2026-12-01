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
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public class TunnelProxy : IDisposable
    {
        #region variables

        const int TUNNEL_WAIT_TIMEOUT = 10000;

        // A tunnel with no traffic in either direction for this long is closed so a stalled peer cannot hold the socket and tunnel forever.
        internal static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromMinutes(10);

        readonly TimeSpan _idleTimeout;
        IdleWatchdog? _idleWatchdog;

        readonly Socket _remoteSocket;
        readonly EndPoint _remoteEP;
        readonly string _sslTargetHost;
        readonly bool _enableSsl;
        readonly bool _ignoreCertificateErrors;

        readonly Socket _tunnelListener;
        readonly IPEndPoint _tunnelEP;
        Socket? _tunnelSocket;

        // Streams wrapping the sockets are kept so Dispose releases them, including an SslStream whose handshake failed or never completed.
        Stream? _remoteStream;
        Stream? _tunnelStream;

        #endregion

        #region constructor

        public TunnelProxy(Socket remoteSocket, EndPoint remoteEP, bool enableSsl, bool ignoreCertificateErrors, string? sslTargetHost = null, TimeSpan? idleTimeout = null)
        {
            if (idleTimeout.HasValue && (idleTimeout.Value <= TimeSpan.Zero))
                throw new ArgumentOutOfRangeException(nameof(idleTimeout));

            _idleTimeout = idleTimeout ?? DefaultIdleTimeout;
            _remoteSocket = remoteSocket;
            _remoteEP = remoteEP;
            _sslTargetHost = string.IsNullOrWhiteSpace(sslTargetHost) ? remoteEP.GetAddress() : sslTargetHost.Trim().TrimEnd('.');
            _enableSsl = enableSsl;
            _ignoreCertificateErrors = ignoreCertificateErrors;

            //start local tunnel
            IPEndPoint bindEP;

            if (_remoteSocket.AddressFamily == AddressFamily.InterNetworkV6)
                bindEP = new IPEndPoint(IPAddress.IPv6Loopback, 0);
            else
                bindEP = new IPEndPoint(IPAddress.Loopback, 0);

            _tunnelListener = new Socket(bindEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            try
            {
                _tunnelListener.NoDelay = true;
                _tunnelListener.Bind(bindEP);
                _tunnelListener.Listen(1);
            }
            catch
            {
                _tunnelListener.Dispose();
                throw;
            }

            _tunnelEP = (_tunnelListener.LocalEndPoint as IPEndPoint)!;

            //accept tunnel connection async
            _ = AcceptTunnelConnectionAsync();
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        volatile bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            _disposed = true; //set first so a concurrent AdoptTunnelSocket either is seen by this disposal or sees the flag and disposes its own socket

            if (disposing)
            {
                if (_remoteSocket != null)
                {
                    try
                    {
                        if (_remoteSocket.Connected)
                            _remoteSocket.Shutdown(SocketShutdown.Both);
                    }
                    catch
                    { }

                    _remoteSocket.Dispose();
                }

                _tunnelListener?.Dispose();

                _idleWatchdog?.Dispose();

                if (_tunnelSocket != null)
                {
                    try
                    {
                        if (_tunnelSocket.Connected)
                            _tunnelSocket.Shutdown(SocketShutdown.Both);
                    }
                    catch
                    { }

                    _tunnelSocket.Dispose();
                }

                //the sockets are already closed, so disposing the streams cannot block on a TLS close_notify
                DisposeStream(Interlocked.Exchange(ref _remoteStream, null));
                DisposeStream(Interlocked.Exchange(ref _tunnelStream, null));
            }

            _disposed = true;
        }

        #endregion

        #region static

        public static Task<TunnelProxy> CreateTunnelProxyAsync(EndPoint remoteEP, bool enableSsl, bool ignoreCertificateErrors, CancellationToken cancellationToken = default)
        {
            return CreateTunnelProxyAsync(remoteEP, enableSsl, ignoreCertificateErrors, sslTargetHost: null, cancellationToken);
        }

        public static Task<TunnelProxy> CreateTunnelProxyAsync(EndPoint remoteEP, bool enableSsl, bool ignoreCertificateErrors, string? sslTargetHost, CancellationToken cancellationToken = default)
        {
            return CreateTunnelProxyAsync(remoteEP, enableSsl, ignoreCertificateErrors, sslTargetHost, NetProxy.DefaultConnectTimeoutMilliseconds, cancellationToken);
        }

        // A black-holed remote must not leave the connect pending until the OS gives up (same bound as NetProxy).
        internal static async Task<TunnelProxy> CreateTunnelProxyAsync(EndPoint remoteEP, bool enableSsl, bool ignoreCertificateErrors, string? sslTargetHost, int connectTimeoutMilliseconds, CancellationToken cancellationToken)
        {
            using CancellationTokenSource connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectTimeout.CancelAfter(connectTimeoutMilliseconds);

            IPEndPoint ep = await remoteEP.GetIPEndPointAsync(cancellationToken: connectTimeout.Token);

            Socket socket = new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            try
            {
                await socket.ConnectAsync(ep, connectTimeout.Token);

                socket.NoDelay = true;

                return new TunnelProxy(socket, remoteEP, enableSsl, ignoreCertificateErrors, sslTargetHost);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        #endregion

        #region private

        // The tunnel listens on loopback. When PeerOwnedByCurrentProcess can determine ownership, only a loopback peer owned by this process is
        // accepted (blocks another local user from winning the Accept race). When ownership is unknown (null), loopback peers are still accepted
        // so platforms without a PID lookup keep working; callers should still connect to TunnelEndPoint immediately after creating the tunnel.
        // Default uses a Windows TCP table PID lookup; tests may replace this.
        internal static Func<IPEndPoint, bool?> PeerOwnedByCurrentProcess { get; set; } = TryGetWindowsPeerOwnedByCurrentProcess;

        // UDP tunnels use the UDP owner-PID table. The TCP table never contains a UDP peer, so reusing PeerOwnedByCurrentProcess would never refuse.
        // Tests may replace this.
        internal static Func<IPEndPoint, bool?> UdpPeerOwnedByCurrentProcess { get; set; } = TryGetWindowsUdpPeerOwnedByCurrentProcess;

        internal static bool IsExpectedTunnelPeer(EndPoint? peer, AddressFamily tunnelFamily)
        {
            return IsExpectedTunnelPeerAsync(peer, tunnelFamily, CancellationToken.None).GetAwaiter().GetResult();
        }

        // Retries ownership lookup briefly: the TCP table can lag Accept, so a same-process client may look unknown for a moment.
        // owned==false always refuses. On Windows, owned==null after retries also refuses (missing row / unknown PID).
        // Off Windows there is no owner-PID API, so unknown still accepts.
        internal static async Task<bool> IsExpectedTunnelPeerAsync(EndPoint? peer, AddressFamily tunnelFamily, CancellationToken cancellationToken)
        {
            if (peer is not IPEndPoint ipPeer)
                return false;

            if (ipPeer.AddressFamily != tunnelFamily)
                return false;

            if (!IPAddress.IsLoopback(ipPeer.Address))
                return false;

            for (int attempt = 0; attempt < 5; attempt++)
            {
                bool? owned = PeerOwnedByCurrentProcess(ipPeer);
                if (owned == true)
                    return true;
                if (owned == false)
                    return false;

                if (attempt < 4)
                    await Task.Delay(20, cancellationToken).ConfigureAwait(false);
            }

            return !OperatingSystem.IsWindows(); // Windows: fail closed when ownership stays unknown
        }

        // Returns true/false when the Windows TCP owner-PID table identifies the peer; null when unavailable or the row is missing.
        internal static bool? TryGetWindowsPeerOwnedByCurrentProcess(IPEndPoint peer)
        {
            return TryGetWindowsPeerOwnedByProcess(peer, Environment.ProcessId);
        }

        // Same as TryGetWindowsPeerOwnedByCurrentProcess but for an arbitrary process id (e.g. a child Tor process).
        internal static bool? TryGetWindowsPeerOwnedByProcess(IPEndPoint peer, int processId)
        {
            if (!OperatingSystem.IsWindows() || (peer is null))
                return null;

            try
            {
                return TcpPeerOwner.IsOwnedByProcess(peer, processId);
            }
            catch
            {
                return null;
            }
        }

        // Returns true/false when the Windows UDP owner-PID table identifies the peer; null when unavailable or the row is missing.
        internal static bool? TryGetWindowsUdpPeerOwnedByCurrentProcess(IPEndPoint peer)
        {
            if (!OperatingSystem.IsWindows() || (peer is null))
                return null;

            try
            {
                return UdpPeerOwner.IsOwnedByProcess(peer, Environment.ProcessId);
            }
            catch
            {
                return null;
            }
        }

        static int NetworkOrderPort(uint portField)
        {
            // The port fields are stored in network byte order in the low-order 16 bits.
            return (int)(((portField & 0xFF) << 8) | ((portField >> 8) & 0xFF));
        }

        static class TcpPeerOwner
        {
            const int AF_INET = 2;
            const int AF_INET6 = 23;
            const int TCP_TABLE_OWNER_PID_CONNECTIONS = 5;

            [StructLayout(LayoutKind.Sequential)]
            struct MIB_TCPROW_OWNER_PID
            {
                public uint state;
                public uint localAddr;
                public uint localPort;
                public uint remoteAddr;
                public uint remotePort;
                public uint owningPid;
            }

            [StructLayout(LayoutKind.Sequential)]
            struct MIB_TCP6ROW_OWNER_PID
            {
                public uint localAddr0, localAddr1, localAddr2, localAddr3;
                public uint localScopeId;
                public uint localPort;
                public uint remoteAddr0, remoteAddr1, remoteAddr2, remoteAddr3;
                public uint remoteScopeId;
                public uint remotePort;
                public uint state;
                public uint owningPid;
            }

            [DllImport("iphlpapi.dll", SetLastError = true)]
            static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

            public static bool? IsOwnedByProcess(IPEndPoint peer, int processId)
            {
                int family = peer.AddressFamily == AddressFamily.InterNetworkV6 ? AF_INET6 : AF_INET;
                int size = 0;
                uint result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
                if ((result != 122) && (result != 0)) // ERROR_INSUFFICIENT_BUFFER or success
                    return null;

                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    result = GetExtendedTcpTable(buffer, ref size, false, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
                    if (result != 0)
                        return null;

                    int count = Marshal.ReadInt32(buffer);
                    IntPtr row = buffer + 4;
                    int peerPort = peer.Port;

                    if (family == AF_INET)
                    {
                        byte[] peerBytes = peer.Address.GetAddressBytes();
                        uint peerAddr = BitConverter.ToUInt32(peerBytes, 0);
                        int stride = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                        for (int i = 0; i < count; i++)
                        {
                            MIB_TCPROW_OWNER_PID entry = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(row);
                            if ((NetworkOrderPort(entry.localPort) == peerPort) && (entry.localAddr == peerAddr))
                                return unchecked((int)entry.owningPid) == processId;

                            row += stride;
                        }
                    }
                    else
                    {
                        byte[] peerBytes = peer.Address.GetAddressBytes();
                        int stride = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

                        for (int i = 0; i < count; i++)
                        {
                            MIB_TCP6ROW_OWNER_PID entry = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(row);
                            if (NetworkOrderPort(entry.localPort) != peerPort)
                            {
                                row += stride;
                                continue;
                            }

                            Span<byte> local = stackalloc byte[16];
                            BitConverter.TryWriteBytes(local.Slice(0, 4), entry.localAddr0);
                            BitConverter.TryWriteBytes(local.Slice(4, 4), entry.localAddr1);
                            BitConverter.TryWriteBytes(local.Slice(8, 4), entry.localAddr2);
                            BitConverter.TryWriteBytes(local.Slice(12, 4), entry.localAddr3);
                            if (local.SequenceEqual(peerBytes))
                                return unchecked((int)entry.owningPid) == processId;

                            row += stride;
                        }
                    }

                    return null; // peer row not found yet
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        static class UdpPeerOwner
        {
            const int AF_INET = 2;
            const int AF_INET6 = 23;
            const int UDP_TABLE_OWNER_PID = 1;

            [StructLayout(LayoutKind.Sequential)]
            struct MIB_UDPROW_OWNER_PID
            {
                public uint localAddr;
                public uint localPort;
                public uint owningPid;
            }

            [StructLayout(LayoutKind.Sequential)]
            struct MIB_UDP6ROW_OWNER_PID
            {
                public uint localAddr0, localAddr1, localAddr2, localAddr3;
                public uint localScopeId;
                public uint localPort;
                public uint owningPid;
            }

            [DllImport("iphlpapi.dll", SetLastError = true)]
            static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

            public static bool? IsOwnedByProcess(IPEndPoint peer, int processId)
            {
                bool? primary = LookupFamily(peer, processId, peer.AddressFamily == AddressFamily.InterNetworkV6 ? AF_INET6 : AF_INET, matchIpv4Mapped: false);
                if (primary == true || primary == false)
                    return primary;

                // Dual-mode sockets bound to [::] may send to an IPv4 loopback peer while only appearing in the IPv6 table.
                if (peer.AddressFamily == AddressFamily.InterNetwork)
                    return LookupFamily(peer, processId, AF_INET6, matchIpv4Mapped: true);

                return primary;
            }

            static bool? LookupFamily(IPEndPoint peer, int processId, int family, bool matchIpv4Mapped)
            {
                // Retry with slack when the table grows between the sizing call and the fetch (ERROR_INSUFFICIENT_BUFFER = 122).
                int size = 0;
                uint result = GetExtendedUdpTable(IntPtr.Zero, ref size, false, family, UDP_TABLE_OWNER_PID, 0);
                if ((result != 122) && (result != 0))
                    return null;

                for (int attempt = 0; attempt < 3; attempt++)
                {
                    int allocSize = size + 1024;
                    IntPtr buffer = Marshal.AllocHGlobal(allocSize);
                    try
                    {
                        size = allocSize;
                        result = GetExtendedUdpTable(buffer, ref size, false, family, UDP_TABLE_OWNER_PID, 0);
                        if (result == 122)
                            continue; // table grew; retry with the new size from the API

                        if (result != 0)
                            return null;

                        return MatchRows(buffer, peer, processId, family, matchIpv4Mapped);
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buffer);
                    }
                }

                return null;
            }

            static bool? MatchRows(IntPtr buffer, IPEndPoint peer, int processId, int family, bool matchIpv4Mapped)
            {
                int count = Marshal.ReadInt32(buffer);
                IntPtr row = buffer + 4;
                int peerPort = peer.Port;

                // Auto-bound UDP sockets appear as 0.0.0.0:port / [::]:port even when the peer is seen as 127.0.0.1:port.
                // Match exact and wildcard rows; any foreign PID on those rows means not owned by us.
                bool sawSelf = false;
                bool sawOther = false;

                if (family == AF_INET)
                {
                    byte[] peerBytes = peer.Address.GetAddressBytes();
                    uint peerAddr = BitConverter.ToUInt32(peerBytes, 0);
                    int stride = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();

                    for (int i = 0; i < count; i++)
                    {
                        MIB_UDPROW_OWNER_PID entry = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(row);
                        if ((NetworkOrderPort(entry.localPort) == peerPort) && ((entry.localAddr == peerAddr) || (entry.localAddr == 0)))
                        {
                            if (unchecked((int)entry.owningPid) == processId)
                                sawSelf = true;
                            else
                                sawOther = true;
                        }

                        row += stride;
                    }
                }
                else
                {
                    byte[] peerBytes = peer.Address.GetAddressBytes();
                    int stride = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();
                    Span<byte> local = stackalloc byte[16];
                    Span<byte> wildcard = stackalloc byte[16];
                    Span<byte> v4MappedWildcard = stackalloc byte[16];
                    Span<byte> v4MappedPeer = stackalloc byte[16];
                    if (matchIpv4Mapped && peerBytes.Length == 4)
                    {
                        v4MappedWildcard[10] = 0xFF;
                        v4MappedWildcard[11] = 0xFF;
                        v4MappedPeer[10] = 0xFF;
                        v4MappedPeer[11] = 0xFF;
                        peerBytes.CopyTo(v4MappedPeer.Slice(12, 4));
                    }

                    for (int i = 0; i < count; i++)
                    {
                        MIB_UDP6ROW_OWNER_PID entry = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(row);
                        if (NetworkOrderPort(entry.localPort) != peerPort)
                        {
                            row += stride;
                            continue;
                        }

                        BitConverter.TryWriteBytes(local.Slice(0, 4), entry.localAddr0);
                        BitConverter.TryWriteBytes(local.Slice(4, 4), entry.localAddr1);
                        BitConverter.TryWriteBytes(local.Slice(8, 4), entry.localAddr2);
                        BitConverter.TryWriteBytes(local.Slice(12, 4), entry.localAddr3);
                        bool matched = local.SequenceEqual(peerBytes) || local.SequenceEqual(wildcard);
                        if (matchIpv4Mapped)
                            matched = matched || local.SequenceEqual(v4MappedWildcard) || local.SequenceEqual(v4MappedPeer);

                        if (matched)
                        {
                            if (unchecked((int)entry.owningPid) == processId)
                                sawSelf = true;
                            else
                                sawOther = true;
                        }

                        row += stride;
                    }
                }

                if (sawOther)
                    return false;

                if (sawSelf)
                    return true;

                return null; // peer row not found yet
            }
        }

        // Stores the accepted socket for disposal; when Dispose already ran, the socket would never be released, so it is disposed here.
        internal bool AdoptTunnelSocket(Socket accepted)
        {
            _tunnelSocket = accepted;

            if (_disposed)
            {
                try
                {
                    accepted.Dispose();
                }
                catch
                { }

                return false;
            }

            return true;
        }

        private static void DisposeStream(Stream? stream)
        {
            try
            {
                stream?.Dispose();
            }
            catch
            { }
        }

        // Stores a stream for disposal; when Dispose already ran it is disposed here. A later call replaces the earlier stream (an SslStream owns the
        // NetworkStream it wraps), so only the outermost stream is tracked.
        internal bool AdoptRemoteStream(Stream stream)
        {
            _remoteStream = stream;

            if (_disposed)
            {
                DisposeStream(Interlocked.Exchange(ref _remoteStream, null));
                return false;
            }

            return true;
        }

        internal bool AdoptTunnelStream(Stream stream)
        {
            _tunnelStream = stream;

            if (_disposed)
            {
                DisposeStream(Interlocked.Exchange(ref _tunnelStream, null));
                return false;
            }

            return true;
        }

        private async Task AcceptTunnelConnectionAsync()
        {
            try
            {
                Socket accepted = await TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                {
                    while (true)
                    {
                        Socket candidate = await _tunnelListener.AcceptAsync(cancellationToken1);

                        if (await IsExpectedTunnelPeerAsync(candidate.RemoteEndPoint, _tunnelListener.AddressFamily, cancellationToken1))
                            return candidate;

                        //not an accepted loopback peer of the tunnel family: refuse it and keep waiting for the real client
                        candidate.Dispose();
                    }
                }, TUNNEL_WAIT_TIMEOUT);

                _tunnelListener.Dispose();

                if (!AdoptTunnelSocket(accepted))
                    return;

                Stream remoteStream = new NetworkStream(_remoteSocket);

                if (!AdoptRemoteStream(remoteStream))
                    return;

                if (_enableSsl)
                {
                    SslStream sslStream;

                    if (_ignoreCertificateErrors)
                    {
                        sslStream = new SslStream(remoteStream, false, delegate (object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors sslPolicyErrors)
                        {
                            return true; //ignore cert errors
                        });
                    }
                    else
                    {
                        sslStream = new SslStream(remoteStream);
                    }

                    //tracked before the handshake so a failed or timed out authentication still disposes it (and the NetworkStream it owns)
                    if (!AdoptRemoteStream(sslStream))
                        return;

                    await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions() { TargetHost = _sslTargetHost }, cancellationToken1);
                    }, TUNNEL_WAIT_TIMEOUT);

                    remoteStream = sslStream;
                }

                Stream tunnelStream = new NetworkStream(accepted);

                if (!AdoptTunnelStream(tunnelStream))
                    return;

                IdleWatchdog watchdog = new IdleWatchdog(_idleTimeout);
                _idleWatchdog = watchdog;

                if (_disposed)
                {
                    watchdog.Dispose();
                    return;
                }

                _ = RunTunnelAsync(remoteStream, tunnelStream, watchdog);
            }
            catch
            {
                Dispose();
            }
        }

        // Pumps both directions. A clean EOF in one direction only half-closes the opposite peer, so a request that ends with a half-close can still
        // receive its complete reply; the tunnel is disposed once both directions have finished, or at once when either direction fails or goes idle.
        private async Task RunTunnelAsync(Stream remoteStream, Stream tunnelStream, IdleWatchdog watchdog)
        {
            async Task PumpAsync(Stream source, Stream destination, Socket destinationSocket)
            {
                try
                {
                    await CopyWithIdleTimeoutAsync(source, destination, watchdog);
                }
                catch
                {
                    Dispose(); //failure or idle timeout: tear down both ends so the other direction cannot linger
                    return;
                }

                await HalfCloseAsync(destination, destinationSocket);
            }

            Socket? tunnelSocket = _tunnelSocket;
            if (tunnelSocket is null)
            {
                Dispose();
                return;
            }

            try
            {
                await Task.WhenAll(PumpAsync(remoteStream, tunnelStream, tunnelSocket), PumpAsync(tunnelStream, remoteStream, _remoteSocket));
            }
            finally
            {
                Dispose();
            }
        }

        // Signals end of data to the peer without closing the receive side.
        private static async Task HalfCloseAsync(Stream destination, Socket destinationSocket)
        {
            try
            {
                if (destination is SslStream sslStream)
                    await sslStream.ShutdownAsync(); //TLS close_notify

                if (destinationSocket.Connected)
                    destinationSocket.Shutdown(SocketShutdown.Send);
            }
            catch
            { }
        }

        // Both directions share one watchdog, so traffic either way keeps the tunnel open.
        private static async Task CopyWithIdleTimeoutAsync(Stream source, Stream destination, IdleWatchdog watchdog)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                while (true)
                {
                    int bytesRead = await source.ReadAsync(buffer.AsMemory(), watchdog.Token);
                    if (bytesRead < 1)
                        break;

                    watchdog.Touch();

                    await destination.WriteAsync(buffer.AsMemory(0, bytesRead), watchdog.Token);
                    watchdog.Touch();
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }

        #endregion

        #region properties

        public EndPoint RemoteEndPoint
        { get { return _remoteEP; } }

        internal string SslTargetHost
        { get { return _sslTargetHost; } }

        public IPEndPoint TunnelEndPoint
        { get { return _tunnelEP; } }

        public bool IsBroken
        { get { return _disposed; } }

        #endregion
    }
}
