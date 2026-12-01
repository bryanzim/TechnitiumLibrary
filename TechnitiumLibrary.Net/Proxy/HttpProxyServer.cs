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
using System.IO;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net.Http;

namespace TechnitiumLibrary.Net.Proxy
{
    public class HttpProxyServer : IDisposable
    {
        #region variables

        const int CLIENT_REQUEST_TIMEOUT = 30000;

        // Proxied request bodies larger than this are rejected.
        internal const int MAX_PROXY_CONTENT_LENGTH = 64 * 1024 * 1024;
        internal const int DefaultMaxSessions = 1024;

        readonly IPEndPoint _localEP;
        readonly IProxyServerConnectionManager _connectionManager;
        readonly IProxyServerAuthenticationManager? _authenticationManager;

        readonly Socket _listener;
        readonly ConcurrentDictionary<ProxyServerSession, object?> _sessions = new ConcurrentDictionary<ProxyServerSession, object?>();
        readonly int _maxSessions;
        readonly bool _allowLocalDestinations;
        readonly ProxySessionSourceLimiter _sourceLimiter = new ProxySessionSourceLimiter();

        #endregion

        #region constructors

        public HttpProxyServer(IProxyServerConnectionManager? connectionManager = null, IProxyServerAuthenticationManager? authenticationManager = null, int backlog = 10, int maxSessions = DefaultMaxSessions, bool allowLocalDestinations = false)
            : this(new IPEndPoint(IPAddress.Loopback, 0), connectionManager, authenticationManager, backlog, maxSessions, allowLocalDestinations)
        { }

        // allowLocalDestinations: when the connection manager forwards to another proxy (ResolvesDestinationsLocally=false), loopback/private/link-local/metadata
        // destinations are refused unless this is true, so a proxy client cannot reach the upstream proxy's own network.
        public HttpProxyServer(IPEndPoint localEP, IProxyServerConnectionManager? connectionManager = null, IProxyServerAuthenticationManager? authenticationManager = null, int backlog = 10, int maxSessions = DefaultMaxSessions, bool allowLocalDestinations = false)
        {
            if (maxSessions < 1)
                throw new ArgumentOutOfRangeException(nameof(maxSessions));

            _listener = new Socket(localEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            _listener.Bind(localEP);
            _listener.Listen(backlog);
            _listener.NoDelay = true;

            _localEP = (IPEndPoint)_listener.LocalEndPoint!;
            _connectionManager = connectionManager ?? new DefaultProxyServerConnectionManager();
            _authenticationManager = WrapAuthenticationManager(authenticationManager);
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
                while (true)
                {
                    Socket socket;

                    try
                    {
                        socket = await _listener.AcceptAsync();
                    }
                    catch (Exception ex) when (SocksProxyServer.ShouldContinueAcceptLoop(ex, _disposed))
                    {
                        await Task.Delay(SocksProxyServer.AcceptLoopBackoffMilliseconds);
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

                    ProxyServerSession session = new ProxyServerSession(socket, _localEP, _connectionManager, _authenticationManager, _allowLocalDestinations);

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

        internal static bool TryParseHttpProxyTarget(string requestPathAndQuery, string? hostHeader, out EndPoint? endPoint, out string requestPath)
        {
            endPoint = null;
            requestPath = requestPathAndQuery ?? "/";

            // Absolute-form https:// would be fetched over cleartext TCP; TLS origins must use CONNECT (RFC 9110 §9.3.6 / proxy practice).
            if (Uri.TryCreate(requestPathAndQuery, UriKind.Absolute, out Uri? requestUri)
                && (requestUri.Scheme == Uri.UriSchemeHttp)
                && !string.IsNullOrEmpty(requestUri.Host))
            {
                endPoint = EndPointExtensions.GetEndPoint(requestUri.Host, requestUri.Port);
                requestPath = requestUri.PathAndQuery;
                return true;
            }

            if (Uri.TryCreate(requestPathAndQuery, UriKind.Absolute, out Uri? httpsUri)
                && (httpsUri.Scheme == Uri.UriSchemeHttps))
            {
                endPoint = null;
                requestPath = requestPathAndQuery;
                return false;
            }

            if (string.IsNullOrEmpty(hostHeader) || !EndPointExtensions.TryParse(hostHeader, out endPoint))
                return false;

            if (endPoint.GetPort() == 0)
                endPoint.SetPort(80);

            return true;
        }

        #endregion

        #region static

        // Maps a session failure to a client response without leaking internals: only HttpProxyServerException messages (written for the client)
        // are echoed; network failures become 502/504 and everything else a fixed 500 body.
        internal static void GetErrorResponse(Exception ex, out int statusCode, out string content)
        {
            if (ex is HttpProxyServerException)
            {
                statusCode = 400;
                content = "<h1>400 Bad Request</h1>";

                if (!string.IsNullOrEmpty(ex.Message))
                    content += "<p>" + WebUtility.HtmlEncode(ex.Message) + "</p>";

                return;
            }

            if (IsGatewayTimeout(ex))
            {
                statusCode = 504;
                content = "<h1>504 Gateway Timeout</h1>";
                return;
            }

            if (IsUpstreamFailure(ex))
            {
                statusCode = 502;
                content = "<h1>502 Bad Gateway</h1>";
                return;
            }

            // The request parser reports malformed or oversized client requests this way; its message is not echoed.
            if (ex is System.Net.Http.HttpRequestException)
            {
                statusCode = 400;
                content = "<h1>400 Bad Request</h1>";
                return;
            }

            statusCode = 500;
            content = "<h1>500 Internal Server Error</h1>";
        }

        static bool IsGatewayTimeout(Exception? ex)
        {
            for (int depth = 0; (ex is not null) && (depth < 8); depth++, ex = ex.InnerException)
            {
                if ((ex is TimeoutException) || (ex is SocketException { SocketErrorCode: SocketError.TimedOut }))
                    return true;
            }

            return false;
        }

        static bool IsUpstreamFailure(Exception? ex)
        {
            for (int depth = 0; (ex is not null) && (depth < 8); depth++, ex = ex.InnerException)
            {
                if ((ex is SocketException) || (ex is NetProxyException))
                    return true;
            }

            return false;
        }

        // Reject destinations that would dial this listener and recurse until sockets are exhausted.
        internal static bool IsSelfDestination(EndPoint destination, IPEndPoint proxyLocalEP)
        {
            return IsSelfDestination(destination, proxyLocalEP, IsLocalInterfaceAddress);
        }

        // isLocalAddress reports whether an address belongs to this host; it is only consulted when the listener is bound to Any/IPv6Any.
        internal static bool IsSelfDestination(EndPoint destination, IPEndPoint proxyLocalEP, Func<IPAddress, bool> isLocalAddress)
        {
            if ((destination is null) || (proxyLocalEP is null))
                return false;

            if (destination is DomainEndPoint domain)
            {
                if (domain.Port != proxyLocalEP.Port)
                    return false;

                // Hostnames that resolve only to this host still recurse through the proxy.
                return IsLoopbackHostName(domain.Address);
            }

            if (destination is not IPEndPoint ip)
            {
                if (!EndPointExtensions.TryParse(destination.ToString(), out EndPoint? parsed))
                    return false;

                return IsSelfDestination(parsed, proxyLocalEP, isLocalAddress);
            }

            if (ip.Port != proxyLocalEP.Port)
                return false;

            IPAddress destAddress = NormalizeComparableAddress(ip.Address);
            IPAddress localAddress = NormalizeComparableAddress(proxyLocalEP.Address);

            if (destAddress.Equals(localAddress))
                return true;

            bool listenerIsWildcard = localAddress.Equals(IPAddress.Any) || localAddress.Equals(IPAddress.IPv6Any);

            // Connecting to 0.0.0.0/:: reaches the local stack on many platforms (loopback listener included).
            if (destAddress.Equals(IPAddress.Any) || destAddress.Equals(IPAddress.IPv6Any))
                return true;

            if (IPAddress.IsLoopback(destAddress))
                return IPAddress.IsLoopback(localAddress) || listenerIsWildcard;

            // A listener bound to Any/IPv6Any accepts connections to every address that this host owns, so only those recurse.
            // A remote host that merely uses the same port is a legitimate destination and must not be refused.
            if (listenerIsWildcard)
                return (isLocalAddress is not null) && isLocalAddress(destAddress);

            return false;
        }

        // True when the address is assigned to one of this host's network interfaces (scope ids and IPv4-mapped forms are ignored).
        internal static bool IsLocalInterfaceAddress(IPAddress address)
        {
            if (address is null)
                return false;

            address = NormalizeComparableAddress(address);

            if (IPAddress.IsLoopback(address))
                return true;

            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (System.Net.NetworkInformation.UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
                    {
                        IPAddress local = NormalizeComparableAddress(unicast.Address);

                        if (local.AddressFamily == AddressFamily.InterNetworkV6)
                            local = new IPAddress(local.GetAddressBytes()); //drop scope id

                        IPAddress candidate = address;

                        if (candidate.AddressFamily == AddressFamily.InterNetworkV6)
                            candidate = new IPAddress(candidate.GetAddressBytes());

                        if (local.Equals(candidate))
                            return true;
                    }
                }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException)
            {
                //interface list unavailable: fail closed so a wildcard listener never recurses through itself
                return true;
            }

            return false;
        }

        // Re-check after DNS: hostnames that resolve to this listener must not recurse.
        internal static bool IsSelfDestination(IPAddress resolvedAddress, int port, IPEndPoint proxyLocalEP)
        {
            return IsSelfDestination(resolvedAddress, port, proxyLocalEP, IsLocalInterfaceAddress);
        }

        internal static bool IsSelfDestination(IPAddress resolvedAddress, int port, IPEndPoint proxyLocalEP, Func<IPAddress, bool> isLocalAddress)
        {
            if ((resolvedAddress is null) || (proxyLocalEP is null))
                return false;

            return IsSelfDestination(new IPEndPoint(resolvedAddress, port), proxyLocalEP, isLocalAddress);
        }

        // An upstream connection opened by an authenticating chained manager belongs to the user that opened it, so a keep-alive connection must not be reused for a different user.
        internal static bool CanReuseUpstream(EndPoint ep, string? username, EndPoint? lastEP, string? lastUsername, bool upstreamConnected)
        {
            return upstreamConnected && ep.IsEquals(lastEP) && string.Equals(username, lastUsername, StringComparison.Ordinal);
        }

        internal static async Task EnsureDestinationNotSelfAsync(EndPoint destination, IPEndPoint proxyLocalEP, bool resolveHostnames = true, CancellationToken cancellationToken = default)
        {
            await ResolveDestinationNotSelfAsync(destination, proxyLocalEP, resolveHostnames, cancellationToken).ConfigureAwait(false);
        }

        // When resolveHostnames is true: resolve once, reject self addresses, and return an IPEndPoint the caller must connect to (prevents DNS rebinding).
        // When false (chained/Tor managers): only reject literal-IP and localhost-name self targets; pass DomainEndPoint through unresolved.
        // blockLocalDestinations additionally rejects loopback/private/link-local/metadata literals and local names (used when the connection manager is another proxy).
        internal static async Task<EndPoint> ResolveDestinationNotSelfAsync(EndPoint destination, IPEndPoint proxyLocalEP, bool resolveHostnames = true, CancellationToken cancellationToken = default, bool blockLocalDestinations = false)
        {
            if (IsSelfDestination(destination, proxyLocalEP))
                throw new HttpProxyServerException("Proxy destination must not target this proxy.");

            if (blockLocalDestinations && IsLocalDestination(destination))
                throw new HttpProxyServerException("Proxy destination must not be a local or private address.");

            if (destination is not DomainEndPoint domain)
                return destination;

            if (!resolveHostnames)
                return destination;

            IPEndPoint[] allowed = await ResolveAllDestinationsNotSelfAsync(domain, proxyLocalEP, cancellationToken).ConfigureAwait(false);
            return allowed[0];
        }

        // All non-self addresses for a hostname so callers can fall back when the first is unreachable.
        internal static async Task<IPEndPoint[]> ResolveAllDestinationsNotSelfAsync(DomainEndPoint domain, IPEndPoint proxyLocalEP, CancellationToken cancellationToken = default)
        {
            IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(domain.Address, cancellationToken).ConfigureAwait(false);
            List<IPEndPoint> allowed = new List<IPEndPoint>(addresses.Length);
            for (int i = 0; i < addresses.Length; i++)
            {
                if (IsSelfDestination(addresses[i], domain.Port, proxyLocalEP))
                    continue;

                allowed.Add(new IPEndPoint(addresses[i], domain.Port));
            }

            if (allowed.Count == 0)
                throw new HttpProxyServerException("Proxy destination must not target this proxy.");

            return allowed.ToArray();
        }

        internal const int MaxConnectDestinationCandidates = 3;
        internal const int ConnectDestinationDeadlineMilliseconds = 30000;

        // Resolves locally when needed and tries each non-self address so a single dead A/AAAA does not fail the request.
        // Attempts are capped and share one deadline so a name with many black-holed answers cannot hold a session for N×timeout.
        internal static async Task<(Socket Socket, EndPoint ConnectedEndPoint)> ConnectDestinationNotSelfAsync(EndPoint destination, IPEndPoint proxyLocalEP, IProxyServerConnectionManager connectionManager, string? username = null, bool blockLocalDestinations = false, CancellationToken cancellationToken = default)
        {
            if (connectionManager is null)
                throw new ArgumentNullException(nameof(connectionManager));

            bool resolveHostnames = connectionManager.ResolvesDestinationsLocally;

            if (IsSelfDestination(destination, proxyLocalEP))
                throw new HttpProxyServerException("Proxy destination must not target this proxy.");

            if (blockLocalDestinations && IsLocalDestination(destination))
                throw new HttpProxyServerException("Proxy destination must not be a local or private address.");

            if ((destination is DomainEndPoint domain) && resolveHostnames)
            {
                IPEndPoint[] allowed = await ResolveAllDestinationsNotSelfAsync(domain, proxyLocalEP, cancellationToken).ConfigureAwait(false);
                Exception? lastException = null;
                int attempts = Math.Min(allowed.Length, MaxConnectDestinationCandidates);

                using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(ConnectDestinationDeadlineMilliseconds);

                for (int i = 0; i < attempts; i++)
                {
                    try
                    {
                        Socket socket = await ConnectViaManagerAsync(connectionManager, allowed[i], username, deadline.Token).ConfigureAwait(false);
                        return (socket, allowed[i]);
                    }
                    catch (ObjectDisposedException)
                    {
                        throw;
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
                    {
                        throw new SocketException((int)SocketError.TimedOut);
                    }
                    catch (Exception ex) when ((ex is SocketException) || (ex is IOException) || (ex is TimeoutException))
                    {
                        lastException = ex;
                    }

                    if (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                        throw new SocketException((int)SocketError.TimedOut);
                }

                if (lastException is not null)
                    throw lastException;

                throw new HttpProxyServerException("Proxy destination must not target this proxy.");
            }

            EndPoint ep = await ResolveDestinationNotSelfAsync(destination, proxyLocalEP, resolveHostnames, cancellationToken, blockLocalDestinations).ConfigureAwait(false);
            Socket connected = await ConnectViaManagerAsync(connectionManager, ep, username, cancellationToken).ConfigureAwait(false);
            return (connected, ep);
        }

        static async Task<Socket> ConnectViaManagerAsync(IProxyServerConnectionManager connectionManager, EndPoint ep, string? username, CancellationToken cancellationToken)
        {
            if (connectionManager is IProxyServerExtendedConnectionManager extendedConnectionManager)
                return await extendedConnectionManager.ConnectAsync(ep, username, cancellationToken).ConfigureAwait(false);

            return await connectionManager.ConnectAsync(ep, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Local destinations are only refused when the connection manager is another proxy; a manager that resolves locally keeps the old self-check only.
        /// </summary>
        /// <remarks>
        /// When this returns true the destination checks are name/literal based only (see <see cref="IsLocalDestination"/>): a hostname is passed to the
        /// upstream unresolved, so a public-looking name that the upstream resolves to a loopback/private/metadata address is NOT detected here.
        /// A remotely resolving upstream (SOCKS/HTTP proxy, Tor) must therefore enforce its own egress policy; resolving the name locally to check it
        /// would leak the lookup and break names that only the upstream can resolve (e.g. .onion).
        /// </remarks>
        // Always rate-limit credential guessing unless the caller already supplied a throttle.
        internal static IProxyServerAuthenticationManager? WrapAuthenticationManager(IProxyServerAuthenticationManager? authenticationManager)
        {
            if ((authenticationManager is null) || (authenticationManager is ProxyAuthenticationThrottle))
                return authenticationManager;

            return new ProxyAuthenticationThrottle(authenticationManager);
        }

        internal static bool ShouldBlockLocalDestinations(IProxyServerConnectionManager connectionManager, bool allowLocalDestinations)
        {
            return !allowLocalDestinations && (connectionManager is not null) && !connectionManager.ResolvesDestinationsLocally;
        }

        /// <summary>
        /// True for loopback, private, link-local, CGNAT, multicast, unspecified and cloud-metadata literals, plus localhost-style and metadata host names.
        /// </summary>
        /// <remarks>
        /// Blocked statically (no DNS lookup): IP literals (including the integer/hex/octal forms <see cref="IPAddress.TryParse(string, out IPAddress)"/> accepts and
        /// bracketed IPv6); localhost-style and local-zone names (single-label names, <c>*.localhost</c>, <c>*.local</c>, <c>*.internal</c>, <c>*.lan</c>,
        /// <c>*.home.arpa</c>, <c>*.localdomain</c>, <c>*.corp</c>, <c>*.intranet</c>, <c>*.home</c>, <c>*.private</c>, <c>*.svc</c>, reverse <c>*.in-addr.arpa</c>/<c>*.ip6.arpa</c>,
        /// metadata names); and names that embed a private/loopback/link-local/metadata IP literal as wildcard-DNS style labels such as
        /// <c>10.0.0.5.nip.io</c>, <c>app.169.254.169.254.xip.io</c>, <c>10-0-0-5.sslip.io</c>, <c>app-127-0-0-1.nip.io</c> or <c>fe80--1.sslip.io</c>
        /// (see <see cref="HasEmbeddedLocalIPLiteral"/>). Still best-effort only: any other name (including a name whose A/AAAA record points at a private
        /// address, DNS rebinding, or an encoded form not listed above) is not caught here.
        /// <para>
        /// This is a best-effort check on the literal address or the host NAME only; it never resolves anything. On paths where the name is handed to a
        /// remotely resolving upstream (HTTP/SOCKS proxy, Tor, a mixed load balancer picking such a child) a name that is not on the denylist but resolves
        /// to a local/private address at the upstream is not caught, so the upstream must enforce egress policy itself. Paths that resolve locally
        /// (see <see cref="ResolveDestinationNotSelfAsync"/> and the filtered connect in <see cref="LoadBalancingProxyServerConnectionManager"/>) additionally
        /// check the resolved addresses.
        /// </para>
        /// <para>
        /// Names that cannot be resolved locally (e.g. <c>.onion</c>) are never flagged unless they match one of the static rules above.
        /// </para>
        /// </remarks>
        internal static bool IsLocalDestination(EndPoint destination)
        {
            switch (destination)
            {
                case IPEndPoint ip:
                    return NetUtilities.IsPrivateIP(ip.Address);

                case DomainEndPoint domain:
                    {
                        string host = domain.Address;
                        if (string.IsNullOrWhiteSpace(host))
                            return false;

                        host = host.Trim().TrimEnd('.');

                        if ((host.Length > 2) && (host[0] == '[') && (host[^1] == ']'))
                            host = host.Substring(1, host.Length - 2);

                        if (IPAddress.TryParse(host, out IPAddress? literal))
                            return NetUtilities.IsPrivateIP(literal);

                        return IsLoopbackHostName(host) || IsInternalHostName(host) || HasEmbeddedLocalIPLiteral(host);
                    }

                default:
                    return false;
            }
        }

        // Host-string form for callers that have not built an EndPoint. Same denylist as IsLocalDestination(EndPoint), including
        // wildcard-DNS embeddings (10.0.0.1.nip.io, 169-254-169-254.sslip.io). Does not resolve and does not throw on a bad name.
        internal static bool IsLocalDestination(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            if ((host.Length > 2) && (host[0] == '[') && (host[^1] == ']'))
                host = host.Substring(1, host.Length - 2);

            if (host.Length == 0)
                return false;

            if (IPAddress.TryParse(host, out IPAddress? literal))
                return IsLocalDestination(new IPEndPoint(literal, 0));

            if (DomainEndPoint.TryParse(host, out DomainEndPoint? domain))
                return IsLocalDestination(domain);

            return IsLoopbackHostName(host) || IsInternalHostName(host) || HasEmbeddedLocalIPLiteral(host);
        }

        static readonly string[] _internalHostExactNames = ["localhost.localdomain", "ip6-localhost", "ip6-loopback", "ip6-localnet", "metadata", "metadata.goog", "instance-data"];
        static readonly string[] _internalHostSuffixes = [".localdomain", ".local", ".internal", ".lan", ".home.arpa", ".corp", ".intranet", ".home", ".private", ".svc", ".in-addr.arpa", ".ip6.arpa"];

        // Host names that name the local machine, the local network, or a cloud metadata service: any single-label name (resolved via search domains or hosts files),
        // localhost.localdomain, ip6-*, *.local, *.internal, *.lan, *.home.arpa, *.corp, *.intranet, *.home, *.private, metadata.goog, instance-data.
        internal static bool IsInternalHostName(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');

            if (host.Length == 0)
                return false;

            if (host.IndexOf('.') < 0)
                return true; //single-label name

            foreach (string name in _internalHostExactNames)
            {
                if (host.Equals(name, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            if (host.Equals("home.arpa", StringComparison.OrdinalIgnoreCase))
                return true;

            foreach (string suffix in _internalHostSuffixes)
            {
                if (host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// True when the host name embeds an IP literal in wildcard-DNS style (nip.io, xip.io, sslip.io, traefik.me, ...) that is private/loopback/link-local/metadata:
        /// four consecutive dot-separated decimal labels (<c>10.0.0.5.nip.io</c>, <c>www.10.0.0.5</c>), four consecutive dash-separated decimal groups inside a label
        /// (<c>10-0-0-5.sslip.io</c>, <c>app-10-0-0-5.nip.io</c>), or a dash-encoded IPv6 label (<c>fe80--1.sslip.io</c>). Never resolves anything.
        /// </summary>
        internal static bool HasEmbeddedLocalIPLiteral(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            string[] labels = host.Split('.');

            //contiguous dotted quad in labels
            for (int i = 0; i + 4 <= labels.Length; i++)
            {
                if (TryParseDecimalQuad(labels, i, out IPAddress? quad) && NetUtilities.IsPrivateIP(quad))
                    return true;
            }

            foreach (string label in labels)
            {
                if (label.IndexOf('-') < 0)
                    continue;

                //dash separated quad anywhere in the label
                string[] parts = label.Split('-');
                for (int i = 0; i + 4 <= parts.Length; i++)
                {
                    if (TryParseDecimalQuad(parts, i, out IPAddress? quad) && NetUtilities.IsPrivateIP(quad))
                        return true;
                }

                //dash encoded IPv6 (sslip.io style), e.g. fe80--1 or --1 or 0-0-0-0-0-0-0-1
                if (IsDashEncodedIPv6Candidate(label) && IPAddress.TryParse(label.Replace('-', ':'), out IPAddress? v6) && (v6.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6))
                {
                    if (NetUtilities.IsPrivateIP(v6))
                        return true;
                }
            }

            return false;
        }

        static bool IsDashEncodedIPv6Candidate(string label)
        {
            if (label.Length < 3)
                return false;

            foreach (char c in label)
            {
                if (!(c == '-' || char.IsAsciiHexDigit(c)))
                    return false;
            }

            int dashes = 0;
            foreach (char c in label)
            {
                if (c == '-')
                    dashes++;
            }

            return dashes >= 2;
        }

        static bool TryParseDecimalQuad(string[] parts, int start, out IPAddress? address)
        {
            Span<byte> octets = stackalloc byte[4];

            for (int i = 0; i < 4; i++)
            {
                string part = parts[start + i];
                if ((part.Length < 1) || (part.Length > 3))
                {
                    address = null;
                    return false;
                }

                int value = 0;
                foreach (char c in part)
                {
                    if (!char.IsAsciiDigit(c))
                    {
                        address = null;
                        return false;
                    }

                    value = (value * 10) + (c - '0');
                }

                if (value > 255)
                {
                    address = null;
                    return false;
                }

                octets[i] = (byte)value;
            }

            address = new IPAddress(octets);
            return true;
        }

        internal static bool IsLoopbackHostName(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            return host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                || host.Equals("ip6-localhost", StringComparison.OrdinalIgnoreCase)
                || host.Equals("ip6-loopback", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        }

        // Stores socket in slot unless the owner was disposed meanwhile, in which case the socket is disposed and false is returned.
        // The disposed flag and the slot are read and written under the same lock Dispose uses, so a socket is either seen by Dispose or disposed here.
        internal static bool TryAssignSocket<TSocket>(Lock gate, ref bool disposed, ref TSocket slot, TSocket socket) where TSocket : Socket?
        {
            lock (gate)
            {
                if (!disposed)
                {
                    slot = socket;
                    return true;
                }
            }

            socket?.Dispose();
            return false;
        }

        internal static IPAddress NormalizeComparableAddress(IPAddress address)
        {
            if (address is null)
                return IPAddress.None;

            if (address.IsIPv4MappedToIPv6)
                return address.MapToIPv4();

            // IPAddress.Equals compares the scope id, so "::1%5" would not match a listener bound to "::1"; the scope never changes which host it is.
            if ((address.AddressFamily == AddressFamily.InterNetworkV6) && (address.ScopeId != 0))
                return new IPAddress(address.GetAddressBytes());

            return address;
        }

        internal static string DecodeAsciiCredential(byte[] bytes)
        {
            if (bytes is null)
                throw new ArgumentNullException(nameof(bytes));

            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] > 0x7F)
                    throw new HttpProxyServerException("Proxy credentials must be ASCII.");
            }

            return Encoding.ASCII.GetString(bytes);
        }

        // Bound stalled tunnels and request-body uploads so a keep-alive client cannot hold a session forever.
        // Socket.ReceiveTimeout does not apply to ReceiveAsync; use this TimeSpan with PipeToAsync/CopyToAsync instead.
        internal const int ForwardBodyIdleTimeoutMilliseconds = 120000;

        internal static TimeSpan ForwardBodyIdleTimeout
        { get { return TimeSpan.FromMilliseconds(ForwardBodyIdleTimeoutMilliseconds); } }

        internal readonly struct ForwardBodyFraming
        {
            readonly bool _chunked;
            readonly bool _hasContentLength;
            readonly int _contentLength;

            ForwardBodyFraming(bool chunked, bool hasContentLength, int contentLength)
            {
                _chunked = chunked;
                _hasContentLength = hasContentLength;
                _contentLength = contentLength;
            }

            public bool Chunked
            { get { return _chunked; } }

            public bool HasContentLength
            { get { return _hasContentLength; } }

            public int ContentLength
            { get { return _contentLength; } }

            public static ForwardBodyFraming None()
            {
                return new ForwardBodyFraming(false, false, 0);
            }

            public static ForwardBodyFraming ChunkedBody()
            {
                return new ForwardBodyFraming(true, false, 0);
            }

            public static ForwardBodyFraming KnownLength(int contentLength)
            {
                return new ForwardBodyFraming(false, true, contentLength);
            }
        }

        internal static ForwardBodyFraming CaptureForwardFraming(WebHeaderCollection headers)
        {
            if (headers == null)
                return ForwardBodyFraming.None();

            if (!string.IsNullOrEmpty(headers[HttpRequestHeader.TransferEncoding]))
                return ForwardBodyFraming.ChunkedBody();

            if (HttpRequest.TryParseContentLength(headers[HttpRequestHeader.ContentLength], out int contentLength))
                return ForwardBodyFraming.KnownLength(contentLength);

            return ForwardBodyFraming.None();
        }

        internal static void RestoreForwardFraming(WebHeaderCollection headers, ForwardBodyFraming framing)
        {
            if (headers == null)
                return;

            if (framing.Chunked)
            {
                headers.Remove(HttpRequestHeader.ContentLength);
                headers[HttpRequestHeader.TransferEncoding] = "chunked";
                return;
            }

            if (framing.HasContentLength)
                headers[HttpRequestHeader.ContentLength] = framing.ContentLength.ToString(CultureInfo.InvariantCulture);
        }

        // The origin response is relayed as raw bytes, never parsed, so the proxy cannot tell where one response ends and the next begins. Asking the origin to
        // close after each response makes the end of the response unambiguous and stops leftover or injected bytes from being attributed to a later request.
        internal static void ForceConnectionClose(WebHeaderCollection headers)
        {
            if (headers == null)
                return;

            headers[HttpRequestHeader.Connection] = "close";
        }

        internal static void SanitizeForwardHeaders(WebHeaderCollection headers)
        {
            string connection = headers[HttpRequestHeader.Connection];

            if (!string.IsNullOrEmpty(headers[HttpRequestHeader.TransferEncoding]))
                headers.Remove(HttpRequestHeader.ContentLength);

            headers.Remove(HttpRequestHeader.Connection);
            headers.Remove(HttpRequestHeader.KeepAlive);
            headers.Remove("Proxy-Connection");
            headers.Remove(HttpRequestHeader.Te);
            headers.Remove(HttpRequestHeader.Trailer);
            headers.Remove(HttpRequestHeader.Upgrade);

            if (!string.IsNullOrEmpty(connection))
            {
                foreach (string option in connection.Split(','))
                {
                    string name = option.Trim();
                    if (name.Length > 0)
                        headers.Remove(name);
                }
            }

            foreach (string header in headers.AllKeys)
            {
                if (header.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase))
                    headers.Remove(header);
            }
        }

        internal static string FormatOriginHost(Uri requestUri)
        {
            string host = requestUri.IdnHost;

            if (requestUri.HostNameType == UriHostNameType.IPv6)
                host = "[" + host + "]";

            if (!requestUri.IsDefaultPort)
                host += ":" + requestUri.Port.ToString(CultureInfo.InvariantCulture);

            return host;
        }

        internal static void SetHostFromRequestUri(WebHeaderCollection headers, Uri requestUri)
        {
            if ((headers == null) || (requestUri == null) || !requestUri.IsAbsoluteUri)
                return;

            headers[HttpRequestHeader.Host] = FormatOriginHost(requestUri);
        }

        internal static string FormatOriginRequestLine(string method, string pathAndQuery, string protocol)
        {
            if (ContainsHttpLineBreak(method) || ContainsHttpLineBreak(pathAndQuery) || ContainsHttpLineBreak(protocol))
                throw new HttpProxyServerException("Invalid proxy request.");

            return method + " " + pathAndQuery + " " + protocol + "\r\n";
        }

        internal static bool ContainsHttpLineBreak(string value)
        {
            if (string.IsNullOrEmpty(value))
                return false;

            return (value.IndexOf('\r') >= 0) || (value.IndexOf('\n') >= 0) || (value.IndexOf('\0') >= 0);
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

        #endregion

        // Copies a request body to the origin using the session watchdog shared with the origin-to-client copy: bytes moved here keep the
        // download direction alive and download traffic keeps a slow upload alive. Fails with TimeoutException once the watchdog fires.
        internal static async Task CopyBodyWithWatchdogAsync(Stream source, Stream destination, IdleWatchdog watchdog, bool chunked = false)
        {
            byte[] buffer = new byte[chunked ? 8192 : 64 * 1024];

            while (true)
            {
                int bytesRead;

                try
                {
                    bytesRead = await source.ReadAsync(buffer, 0, buffer.Length, watchdog.Token);
                }
                catch (OperationCanceledException) when (watchdog.IsIdle)
                {
                    throw new TimeoutException();
                }

                if (bytesRead < 1)
                    break;

                watchdog.Touch();

                try
                {
                    if (chunked)
                    {
                        await destination.WriteAsync(Encoding.ASCII.GetBytes(bytesRead.ToString("X") + "\r\n"), watchdog.Token);
                        await destination.WriteAsync(buffer.AsMemory(0, bytesRead), watchdog.Token);
                        await destination.WriteAsync(Encoding.ASCII.GetBytes("\r\n"), watchdog.Token);
                    }
                    else
                    {
                        await destination.WriteAsync(buffer.AsMemory(0, bytesRead), watchdog.Token);
                    }
                }
                catch (OperationCanceledException) when (watchdog.IsIdle)
                {
                    throw new TimeoutException();
                }

                watchdog.Touch();
            }

            if (chunked)
                await destination.WriteAsync(Encoding.ASCII.GetBytes("0\r\n\r\n"), watchdog.Token);
        }

        internal sealed class OriginCopyGate
        {
            int _generation;
            Task _copy;

            internal int Generation
            { get { return Volatile.Read(ref _generation); } }

            internal bool Owns(int generation)
            {
                return Volatile.Read(ref _generation) == generation;
            }

            internal async Task<int> StopAndWaitAsync(Action stopPrevious)
            {
                int generation = Interlocked.Increment(ref _generation);
                Task previous = _copy;

                if (stopPrevious != null)
                    stopPrevious();

                if (previous != null)
                {
                    try
                    {
                        await previous;
                    }
                    catch
                    { }
                }

                return generation;
            }

            internal void Attach(Task copy)
            {
                _copy = copy;
            }

            internal bool IsCopyRunning
            {
                get
                {
                    Task copy = _copy;
                    return (copy != null) && !copy.IsCompleted;
                }
            }
        }

        class ProxyServerSession : IDisposable
        {
            #region events

            public event EventHandler? Disposed;

            #endregion

            #region variables

            private static readonly char[] spaceSeparator = new char[] { ' ' };
            private static readonly char[] colonSeparator = new char[] { ':' };

            readonly Socket _localSocket;
            readonly IPEndPoint _proxyLocalEP;
            readonly IProxyServerConnectionManager _connectionManager;
            readonly IProxyServerAuthenticationManager? _authenticationManager;
            readonly bool _blockLocalDestinations;

            Socket _remoteSocket;
            readonly OriginCopyGate _originCopy = new OriginCopyGate();

            // One watchdog per plain-HTTP session, shared by the origin-to-client copy and the request-body forward so traffic in either
            // direction keeps a long upload (or a long download) alive. Created lazily; disposed with the session.
            IdleWatchdog? _httpIdleWatchdog;

            #endregion

            #region constructor

            public ProxyServerSession(Socket localSocket, IPEndPoint proxyLocalEP, IProxyServerConnectionManager connectionManager, IProxyServerAuthenticationManager? authenticationManager, bool allowLocalDestinations = false)
            {
                _localSocket = localSocket;
                _proxyLocalEP = proxyLocalEP;
                _connectionManager = connectionManager;
                _authenticationManager = authenticationManager;
                _blockLocalDestinations = ShouldBlockLocalDestinations(connectionManager, allowLocalDestinations);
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
                        _httpIdleWatchdog?.Dispose();
                    }

                    _disposed = true;
                    Disposed?.Invoke(this, EventArgs.Empty);
                }
            }

            #endregion

            #region private

            // Dispose can run while a connect is still in flight (the client hung up or the server shut down); the socket that connect then returns would never be
            // disposed, so it is closed here instead of being stored.
            private void AssignRemoteSocket(Socket socket)
            {
                if (!TryAssignSocket(_disposeLock, ref _disposed, ref _remoteSocket, socket))
                    throw new ObjectDisposedException(nameof(ProxyServerSession));
            }

            private async Task DoConnectAsync(NetworkStream localStream, HttpRequest httpRequest, string? username)
            {
                if (!EndPointExtensions.TryParse(httpRequest.RequestPath, out EndPoint? ep))
                    throw new HttpProxyServerException("Invalid CONNECT request: " + httpRequest.RequestPath);

                if (ep.GetPort() == 0)
                    throw new HttpProxyServerException("CONNECT request must include an explicit port: " + httpRequest.RequestPath);

                // Drop any prior keep-alive origin copy before switching to a CONNECT tunnel.
                await _originCopy.StopAndWaitAsync(delegate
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
                        _remoteSocket = null;
                    }
                });

                (Socket remoteSocket, _) = await ConnectDestinationNotSelfAsync(ep, _proxyLocalEP, _connectionManager, username, _blockLocalDestinations);
                AssignRemoteSocket(remoteSocket);

                //signal client 200 OK
                await localStream.WriteAsync(Encoding.ASCII.GetBytes(httpRequest.Protocol + " 200 OK\r\nConnection: close\r\n\r\n"));

                byte[] pending = HttpBufferedStream.TakePending(localStream);
                if (pending.Length > 0)
                    await _remoteSocket.SendAsync(pending, SocketFlags.None);

                _ = _localSocket.PipeToAsync(_remoteSocket, 64 * 1024, ForwardBodyIdleTimeout).ContinueWith(delegate (Task prevTask) { Dispose(); });
            }

            private Task SendResponseAsync(Exception ex)
            {
                GetErrorResponse(ex, out int statusCode, out string content);
                return SendResponseAsync(statusCode, content);
            }

            private async Task SendResponseAsync(int statusCode, string content)
            {
                string statusString;
                {
                    StringBuilder sb = new StringBuilder();

                    foreach (char c in ((HttpStatusCode)statusCode).ToString().ToCharArray())
                    {
                        if (char.IsUpper(c) && sb.Length > 0)
                            sb.Append(' ');

                        sb.Append(c);
                    }

                    statusString = sb.ToString();
                }

                string authenticate = statusCode == 407 ? "Proxy-Authenticate: Basic realm=\"Proxy\"\r\n" : "";
                string response = "HTTP/1.1 " + statusCode + " " + statusString + "\r\nDate: " + DateTime.UtcNow.ToString("R", CultureInfo.InvariantCulture) + "\r\n" + authenticate + "Connection: close\r\nContent-Type: text/html\r\nContent-Length: " + content.Length + "\r\n\r\n" + content;

                try
                {
                    if (_localSocket.Connected)
                        await _localSocket.SendAsync(Encoding.ASCII.GetBytes(response), SocketFlags.None);
                }
                catch
                { }
            }

            #endregion

            #region public

            public async Task StartAsync()
            {
                bool dontDispose = false;

                try
                {
                    NetworkStream localStream = new NetworkStream(_localSocket);
                    WriteBufferedStream? remoteStream = null;

                    EndPoint? lastEP = null;
                    string? lastUsername = null;

                    while (true)
                    {
                        HttpRequest? httpRequest;

                        // Idle timeout covers the first request and later keep-alive reads.
                        // While the origin response is still streaming, do not apply that idle
                        // timeout or a long download is cut off after 30s.
                        if (_originCopy.IsCopyRunning)
                        {
                            httpRequest = await HttpRequest.ReadRequestAsync(localStream, MAX_PROXY_CONTENT_LENGTH);
                        }
                        else
                        {
                            using (CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource(CLIENT_REQUEST_TIMEOUT))
                            {
                                try
                                {
                                    httpRequest = await HttpRequest.ReadRequestAsync(localStream, MAX_PROXY_CONTENT_LENGTH, timeoutCancellationTokenSource.Token);
                                }
                                catch (OperationCanceledException)
                                {
                                    return; //request timed out; return will cause Dispose() call in finally
                                }
                            }
                        }

                        if (httpRequest == null)
                            return; //connection closed gracefully by client

                        string? username = null;

                        if (_authenticationManager != null)
                        {
                            string? proxyAuth = httpRequest.Headers[HttpRequestHeader.ProxyAuthorization];
                            if (string.IsNullOrEmpty(proxyAuth))
                            {
                                await SendResponseAsync(407, "<h1>Proxy Authentication Required</h1>");
                                return;
                            }

                            string password;
                            {
                                string[] parts = proxyAuth.Split(spaceSeparator, 2);

                                if (!parts[0].Equals("BASIC", StringComparison.OrdinalIgnoreCase) || (parts.Length < 2))
                                {
                                    await SendResponseAsync(407, "<h1>Proxy Authentication Required</h1><p>Proxy authentication method is not supported.</p>");
                                    return;
                                }

                                byte[] decoded;
                                try
                                {
                                    decoded = Convert.FromBase64String(parts[1]);
                                }
                                catch (FormatException)
                                {
                                    await SendResponseAsync(407, "<h1>Proxy Authentication Required</h1><p>Proxy authentication method is not supported.</p>");
                                    return;
                                }

                                string[] credParts = DecodeAsciiCredential(decoded).Split(colonSeparator, 2);
                                if (credParts.Length != 2)
                                {
                                    await SendResponseAsync(407, "<h1>Proxy Authentication Required</h1><p>Proxy authentication method is not supported.</p>");
                                    return;
                                }

                                username = credParts[0];
                                password = credParts[1];
                            }

                            IPAddress? clientAddress = (_localSocket.RemoteEndPoint as IPEndPoint)?.Address;
                            if (!await _authenticationManager.AuthenticateAsync(username, password, clientAddress))
                            {
                                await SendResponseAsync(407, "<h1>Proxy Authentication Required</h1><p>Invalid username or password.</p>");
                                return;
                            }
                        }

                        if (httpRequest.HttpMethod.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                        {
                            await DoConnectAsync(localStream, httpRequest, username);
                            dontDispose = true;
                            break;
                        }
                        else
                        {
                            #region connect to remote server

                            string? hostHeader = httpRequest.Headers[HttpRequestHeader.Host];
                            if (!TryParseHttpProxyTarget(httpRequest.RequestPathAndQuery, hostHeader, out EndPoint? ep, out string requestPathAndQuery) || (ep is null))
                                throw new HttpProxyServerException("Invalid proxy request.");

                            Uri requestUri = null;
                            if (Uri.TryCreate(httpRequest.RequestPathAndQuery, UriKind.Absolute, out Uri? absoluteUri)
                                && (absoluteUri.Scheme == Uri.UriSchemeHttp))
                                requestUri = absoluteUri;

                            EndPoint requestEP = ep;
                            IdleWatchdog idleWatchdog = _httpIdleWatchdog ??= new IdleWatchdog(ForwardBodyIdleTimeout);
                            idleWatchdog.Touch();

                            // Reuse key uses the first allowed address; connect still tries every non-self address on failure.
                            if (_connectionManager.ResolvesDestinationsLocally && (requestEP is DomainEndPoint))
                                ep = await ResolveDestinationNotSelfAsync(requestEP, _proxyLocalEP, resolveHostnames: true, blockLocalDestinations: _blockLocalDestinations);
                            else
                                ep = await ResolveDestinationNotSelfAsync(requestEP, _proxyLocalEP, _connectionManager.ResolvesDestinationsLocally, blockLocalDestinations: _blockLocalDestinations);

                            if (!CanReuseUpstream(ep, username, lastEP, lastUsername, _remoteSocket?.Connected ?? false))
                            {
                                int originGeneration = await _originCopy.StopAndWaitAsync(delegate
                                {
                                    if (_remoteSocket != null)
                                    {
                                        if (_remoteSocket.Connected)
                                        {
                                            try
                                            {
                                                _remoteSocket.Shutdown(SocketShutdown.Both);
                                            }
                                            catch
                                            { }
                                        }

                                        _remoteSocket.Dispose();
                                    }
                                });

                                (Socket remoteSocket, EndPoint connectedEP) = await ConnectDestinationNotSelfAsync(requestEP, _proxyLocalEP, _connectionManager, username, _blockLocalDestinations);
                                AssignRemoteSocket(remoteSocket);

                                remoteStream = new WriteBufferedStream(new NetworkStream(_remoteSocket), 512);

                                lastEP = connectedEP;
                                lastUsername = username;

                                //copy remote socket to local socket only after the previous copy has stopped writing
                                Task originCopy = SocketExtensions.CopyWithWatchdogAsync(_remoteSocket, _localSocket, 64 * 1024, idleWatchdog);
                                _originCopy.Attach(originCopy);
                                _ = originCopy.ContinueWith(delegate (Task prevTask)
                                {
                                    if (!_originCopy.Owns(originGeneration))
                                        return;

                                    try
                                    {
                                        if ((prevTask.Status == TaskStatus.RanToCompletion) && _localSocket.Connected)
                                            _localSocket.Shutdown(SocketShutdown.Both);
                                    }
                                    finally
                                    {
                                        Dispose();
                                    }
                                });
                            }

                            #endregion

                            #region relay client request to server

                            ForwardBodyFraming framing = CaptureForwardFraming(httpRequest.Headers);
                            SanitizeForwardHeaders(httpRequest.Headers);
                            RestoreForwardFraming(httpRequest.Headers, framing);
                            ForceConnectionClose(httpRequest.Headers);
                            SetHostFromRequestUri(httpRequest.Headers, requestUri);

                            await remoteStream!.WriteAsync(Encoding.ASCII.GetBytes(FormatOriginRequestLine(httpRequest.HttpMethod, requestPathAndQuery, httpRequest.Protocol)));
                            await remoteStream.WriteAsync(httpRequest.Headers.ToByteArray());

                            if (httpRequest.InputStream != null)
                            {
                                await CopyBodyWithWatchdogAsync(httpRequest.InputStream, remoteStream, idleWatchdog, framing.Chunked);
                            }

                            await remoteStream.FlushAsync();

                            #endregion
                        }
                    }
                }
                catch (Exception ex)
                {
                    await SendResponseAsync(ex);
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
