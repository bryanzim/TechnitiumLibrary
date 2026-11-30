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
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public enum NetProxyType : byte
    {
        None = 0,
        Http = 1,
        Socks5 = 2
    }

    public abstract class NetProxy : IWebProxy, IProxyServerConnectionManager, IDisposable
    {
        #region variables

        internal readonly static NetProxy NONE = new NoProxy();

        readonly NetProxyType _type;

        protected readonly EndPoint _proxyEP;
        protected readonly NetworkCredential? _credential;

        protected NetProxy? _viaProxy;
        IReadOnlyCollection<NetProxyBypassItem> _bypassList = new List<NetProxyBypassItem> { new NetProxyBypassItem("127.0.0.0/8"), new NetProxyBypassItem("169.254.0.0/16"), new NetProxyBypassItem("fe80::/10"), new NetProxyBypassItem("::1"), new NetProxyBypassItem("localhost") };

        HttpProxyServer _httpProxyServer;
        NetworkCredential? _ephemeralProxyCredential;
        readonly object _httpProxyServerLock = new object();
        bool _disposed;

        #endregion

        #region constructor

        protected NetProxy(NetProxyType type, EndPoint proxyEP, NetworkCredential? credential = null)
        {
            _type = type;
            _proxyEP = proxyEP;
            _credential = credential;
        }

        #endregion

        #region static

        public static NetProxy CreateHttpProxy(string address, int port = 8080, NetworkCredential? credential = null)
        {
            return new HttpProxy(EndPointExtensions.GetEndPoint(address, port), credential);
        }

        public static NetProxy CreateHttpProxy(EndPoint proxyEP, NetworkCredential? credential = null)
        {
            return new HttpProxy(proxyEP, credential);
        }

        public static NetProxy? CreateSystemHttpProxy()
        {
            IWebProxy? proxy = WebRequest.DefaultWebProxy;
            if (proxy == null)
                return null; //no proxy configured

            Uri testUri = new Uri("https://www.google.com/");

            if (proxy.IsBypassed(testUri))
                return null; //no proxy configured

            Uri? proxyAddress = proxy.GetProxy(testUri);
            if ((proxyAddress is null) || proxyAddress.Equals(testUri))
                return null; //no proxy configured

            NetworkCredential credential = proxy.Credentials?.GetCredential(proxyAddress, "BASIC");
            return new HttpProxy(EndPointExtensions.GetEndPoint(proxyAddress.Host, proxyAddress.Port), credential);
        }

        public static NetProxy CreateSocksProxy(string address, int port = 1080, NetworkCredential? credential = null)
        {
            return new SocksProxy(EndPointExtensions.GetEndPoint(address, port), credential);
        }

        public static NetProxy CreateSocksProxy(EndPoint proxyEP, NetworkCredential? credential = null)
        {
            return new SocksProxy(proxyEP, credential);
        }

        public static NetProxy CreateProxy(NetProxyType type, string address, int port, string? username, string? password)
        {
            return CreateProxy(type, address, port, string.IsNullOrEmpty(username) ? null : new NetworkCredential(username, password));
        }

        public static NetProxy CreateProxy(NetProxyType type, string address, int port, NetworkCredential? credential = null)
        {
            switch (type)
            {
                case NetProxyType.Http:
                    return new HttpProxy(EndPointExtensions.GetEndPoint(address, port), credential);

                case NetProxyType.Socks5:
                    return new SocksProxy(EndPointExtensions.GetEndPoint(address, port), credential);

                default:
                    throw new NotSupportedException("Proxy type not supported.");
            }
        }

        public static NetProxy CreateProxy(NetProxyType type, EndPoint proxyEP, NetworkCredential? credential = null)
        {
            switch (type)
            {
                case NetProxyType.Http:
                    return new HttpProxy(proxyEP, credential);

                case NetProxyType.Socks5:
                    return new SocksProxy(proxyEP, credential);

                default:
                    throw new NotSupportedException("Proxy type not supported.");
            }
        }

        #endregion

        #region protected

        internal const int DefaultConnectTimeoutMilliseconds = 30000;

        protected static Task<Socket> GetTcpConnectionAsync(EndPoint ep, CancellationToken cancellationToken)
        {
            return GetTcpConnectionAsync(ep, DefaultConnectTimeoutMilliseconds, cancellationToken);
        }

        // A black-holed proxy address must not leave ConnectAsync pending until the OS gives up.
        internal static async Task<Socket> GetTcpConnectionAsync(EndPoint ep, int connectTimeoutMilliseconds, CancellationToken cancellationToken)
        {
            using CancellationTokenSource connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectTimeout.CancelAfter(connectTimeoutMilliseconds);

            if (ep.AddressFamily == AddressFamily.Unspecified)
                ep = await ep.GetIPEndPointAsync(cancellationToken: connectTimeout.Token);

            Socket socket = new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            try
            {
                await socket.ConnectAsync(ep, connectTimeout.Token);
                socket.NoDelay = true;
                return socket;
            }
            catch
            {
                try
                {
                    socket.Dispose();
                }
                catch
                { }

                throw;
            }
        }

        // Control-plane connection to this proxy, routed through ViaProxy when chained.
        protected Task<Socket> GetProxyControlConnectionAsync(CancellationToken cancellationToken = default)
        {
            if (_viaProxy is null)
                return GetTcpConnectionAsync(_proxyEP, cancellationToken);

            return _viaProxy.ConnectAsync(_proxyEP, cancellationToken);
        }

        protected abstract Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken);

        #endregion

        #region public

        public virtual Uri GetProxy(Uri destination)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (IsBypassed(destination))
                return destination;

            if (_httpProxyServer == null)
            {
                lock (_httpProxyServerLock)
                {
                    // re-check under lock so a concurrent Dispose cannot leave an orphan relay behind
                    ObjectDisposedException.ThrowIf(_disposed, this);

                    if (_httpProxyServer == null)
                    {
                        // Random Basic credential so other local processes cannot use this relay / Tor circuit.
                        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                        _ephemeralProxyCredential = new NetworkCredential("netproxy", password);
                        // This relay only adapts the local application's own requests to this proxy (IWebProxy), so local destinations stay the application's choice.
                        _httpProxyServer = new HttpProxyServer(this, new FixedCredentialAuthenticationManager(_ephemeralProxyCredential), allowLocalDestinations: true);

                        // Every request comes from the local application over loopback, so the per-source cap would only throttle it.
                        _httpProxyServer.MaxSessionsPerSource = HttpProxyServer.DefaultMaxSessions;
                    }
                }
            }

            return new Uri("http://" + _httpProxyServer.LocalEndPoint.ToString());
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            lock (_httpProxyServerLock)
            {
                _disposed = true;

                _httpProxyServer?.Dispose();
                _httpProxyServer = null;
                _ephemeralProxyCredential = null;
            }

            GC.SuppressFinalize(this);
        }

        public bool IsBypassed(Uri host)
        {
            return IsBypassed(EndPointExtensions.GetEndPoint(host.Host, host.Port));
        }

        public bool IsBypassed(EndPoint ep)
        {
            foreach (NetProxyBypassItem bypassItem in _bypassList)
            {
                if (bypassItem.IsMatching(ep))
                    return true;
            }

            return false;
        }

        public async Task<bool> IsProxyAccessibleAsync(bool throwException = false, int timeout = 10000, CancellationToken cancellationToken = default)
        {
            try
            {
                using Socket socket = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                {
                    return GetProxyControlConnectionAsync(cancellationToken1);
                }, timeout, cancellationToken);

                return true;
            }
            catch
            {
                if (throwException)
                    throw;

                return false;
            }
        }

        // Detect ViaProxy cycles that would stack-overflow in ConnectAsync before any await.
        internal static bool WouldCreateViaProxyCycle(NetProxy proxy, NetProxy? via)
        {
            NetProxy? current = via;
            while (current is not null)
            {
                if (ReferenceEquals(current, proxy))
                    return true;

                current = current._viaProxy;
            }

            return false;
        }

        public virtual Task<bool> IsUdpAvailableAsync(CancellationToken cancellationToken = default)
        {
            return Task.FromResult(false);
        }

        public async Task<Socket> ConnectAsync(string address, int port, CancellationToken cancellationToken = default)
        {
            return await ConnectAsync(EndPointExtensions.GetEndPoint(address, port), cancellationToken);
        }

        public async Task<Socket> ConnectAsync(IReadOnlyCollection<IPAddress> addresses, int port, CancellationToken cancellationToken = default)
        {
            IPEndPoint? endPoint = null;
            Exception? lastException = null;

            foreach (IPAddress address in addresses)
            {
                if (endPoint is null)
                    endPoint = new IPEndPoint(address, port);
                else
                    endPoint.Address = address;

                try
                {
                    return await ConnectAsync(endPoint, cancellationToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    lastException = ex;
                }
            }

            ExceptionDispatchInfo.Throw(lastException!);
            throw new InvalidOperationException();
        }

        public async Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            if (IsBypassed(remoteEP))
                return await GetTcpConnectionAsync(remoteEP, cancellationToken);

            if (_viaProxy == null)
                return await ConnectAsync(remoteEP, await GetTcpConnectionAsync(_proxyEP, cancellationToken), cancellationToken);
            else
                return await ConnectAsync(remoteEP, await _viaProxy.ConnectAsync(_proxyEP, cancellationToken), cancellationToken);
        }

        // Upstream proxies (SOCKS/HTTP/Tor) must receive hostnames unresolved so they can route .onion and avoid local DNS leaks.
        public bool ResolvesDestinationsLocally
        { get { return false; } }

        public virtual Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
        {
            throw new NotSupportedException("Bind feature is not supported by the proxy protocol.");
        }

        public virtual Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
        {
            throw new NotSupportedException("UDP transport is not supported by the proxy protocol.");
        }

        public virtual Task<UdpTunnelProxy> CreateUdpTunnelProxyAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException("UDP transport is not supported by the proxy protocol.");
        }

        public Task<TunnelProxy> CreateTunnelProxyAsync(string address, int port, bool enableSsl = false, bool ignoreCertificateErrors = false, CancellationToken cancellationToken = default)
        {
            return CreateTunnelProxyAsync(EndPointExtensions.GetEndPoint(address, port), enableSsl, ignoreCertificateErrors, cancellationToken);
        }

        public Task<TunnelProxy> CreateTunnelProxyAsync(EndPoint remoteEP, bool enableSsl = false, bool ignoreCertificateErrors = false, CancellationToken cancellationToken = default)
        {
            return CreateTunnelProxyAsync(remoteEP, enableSsl, ignoreCertificateErrors, sslTargetHost: null, cancellationToken);
        }

        public async Task<TunnelProxy> CreateTunnelProxyAsync(EndPoint remoteEP, bool enableSsl, bool ignoreCertificateErrors, string? sslTargetHost, CancellationToken cancellationToken = default)
        {
            Socket socket = await ConnectAsync(remoteEP, cancellationToken);

            try
            {
                return new TunnelProxy(socket, remoteEP, enableSsl, ignoreCertificateErrors, sslTargetHost);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public virtual Task<int> UdpQueryAsync(ArraySegment<byte> request, ArraySegment<byte> response, EndPoint remoteEP, int timeout = 10000, int retries = 1, bool expBackoffTimeout = false, Func<int, bool>? isResponseValid = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException("UDP transport is not supported by the proxy protocol.");
        }

        #endregion

        #region properties

        public NetProxyType Type
        { get { return _type; } }

        public EndPoint ProxyEndPoint
        { get { return _proxyEP; } }

        public string Address
        { get { return _proxyEP.GetAddress(); } }

        public int Port
        { get { return _proxyEP.GetPort(); } }

        public NetworkCredential? Credential
        { get { return _credential; } }

        ICredentials? IWebProxy.Credentials
        {
            // Prefer the ephemeral loopback proxy credential created by GetProxy(); fall back to upstream creds.
            get { return (ICredentials?)_ephemeralProxyCredential ?? _credential; }
            set { throw new NotImplementedException(); }
        }

        internal NetworkCredential? EphemeralProxyCredential
        { get { return _ephemeralProxyCredential; } }

        public NetProxy? ViaProxy
        {
            get { return _viaProxy; }
            set
            {
                if ((value is not null) && WouldCreateViaProxyCycle(this, value))
                    throw new ArgumentException("ViaProxy must not form a cycle.", nameof(value));

                _viaProxy = value;
            }
        }

        public IReadOnlyCollection<NetProxyBypassItem> BypassList
        {
            get { return _bypassList; }
            set
            {
                if (value is null)
                    _bypassList = Array.Empty<NetProxyBypassItem>();
                else
                    _bypassList = value;
            }
        }

        #endregion

        class NoProxy : NetProxy
        {
            public NoProxy()
                : base(NetProxyType.None, null!, null)
            { }

            protected override Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken)
            {
                throw new NotImplementedException();
            }
        }

        sealed class FixedCredentialAuthenticationManager : IProxyServerAuthenticationManager
        {
            readonly NetworkCredential _credential;

            public FixedCredentialAuthenticationManager(NetworkCredential credential)
            {
                _credential = credential ?? throw new ArgumentNullException(nameof(credential));
            }

            public bool Authenticate(string username, string password)
            {
                byte[] user = System.Text.Encoding.UTF8.GetBytes(username ?? string.Empty);
                byte[] expectedUser = System.Text.Encoding.UTF8.GetBytes(_credential.UserName ?? string.Empty);
                byte[] pass = System.Text.Encoding.UTF8.GetBytes(password ?? string.Empty);
                byte[] expectedPass = System.Text.Encoding.UTF8.GetBytes(_credential.Password ?? string.Empty);

                bool userOk = System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                    System.Security.Cryptography.SHA256.HashData(user),
                    System.Security.Cryptography.SHA256.HashData(expectedUser));
                bool passOk = System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                    System.Security.Cryptography.SHA256.HashData(pass),
                    System.Security.Cryptography.SHA256.HashData(expectedPass));

                // Hash first so unequal lengths still compare in fixed time via FixedTimeEquals on digests.
                return userOk && passOk;
            }
        }
    }
}
