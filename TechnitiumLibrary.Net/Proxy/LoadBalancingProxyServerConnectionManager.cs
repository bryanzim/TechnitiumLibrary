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
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    /// <summary>
    /// Distributes connections across child connection managers.
    /// </summary>
    /// <remarks>
    /// Mixed mode: when at least one child resolves destinations remotely (<see cref="IProxyServerConnectionManager.ResolvesDestinationsLocally"/> is false)
    /// the set as a whole reports false, so callers pass hostnames through unresolved and skip their local/private checks. A hostname handed to a remotely
    /// resolving child is therefore only screened by name (<c>HttpProxyServer.IsLocalDestination</c>, best-effort); that child (or its upstream) must enforce
    /// egress policy for names that resolve to local/private addresses. Resolving such names here would leak lookups and break names such as .onion.
    /// A hostname handed to a locally resolving child is resolved here and every answer is checked before connecting.
    /// </remarks>
    public class LoadBalancingProxyServerConnectionManager : IProxyServerConnectionManager, IDisposable
    {
        #region events

        public event EventHandler<Exception>? Errors;

        #endregion

        #region variables

        readonly IReadOnlyList<IProxyServerConnectionManager> _ipv4ConnectionManagers;
        readonly IReadOnlyList<IProxyServerConnectionManager> _ipv6ConnectionManagers;
        readonly IReadOnlyCollection<EndPoint> _connectivityCheckEPs;
        readonly bool _redundancyOnly;

        IReadOnlyList<IProxyServerConnectionManager> _workingIpv4ConnectionManagers;
        IReadOnlyList<IProxyServerConnectionManager> _workingIpv6ConnectionManagers;

        readonly Timer _networkCheckTimer;
        const int NETWORK_CHECK_TIMER_INITIAL_INTERVAL = 1000;
        const int NETWORK_CHECK_TIMER_PERIODIC_INTERVAL = 300000; // 5 minutes; avoid probing third-party sites every 30s through every child.
        const int NETWORK_CHECK_CONNECTION_TIMEOUT = 15000;

        #endregion

        #region constructor

        public LoadBalancingProxyServerConnectionManager(IReadOnlyList<IProxyServerConnectionManager> ipv4ConnectionManagers, IReadOnlyList<IProxyServerConnectionManager> ipv6ConnectionManagers, IReadOnlyCollection<EndPoint>? connectivityCheckEPs = null, bool redundancyOnly = false)
        {
            _ipv4ConnectionManagers = ipv4ConnectionManagers;
            _ipv6ConnectionManagers = ipv6ConnectionManagers;
            _connectivityCheckEPs = connectivityCheckEPs ?? new EndPoint[] { new DomainEndPoint("example.com", 443), new DomainEndPoint("example.net", 443) };
            _redundancyOnly = redundancyOnly;

            _workingIpv4ConnectionManagers = _ipv4ConnectionManagers;
            _workingIpv6ConnectionManagers = _ipv6ConnectionManagers;

            _networkCheckTimer = new Timer(async delegate (object? state)
            {
                try
                {
                    //filter out working connection managers from available connection managers
                    List<Task<IProxyServerConnectionManager?>> ipv4Tasks = new List<Task<IProxyServerConnectionManager?>>();
                    List<Task<IProxyServerConnectionManager?>> ipv6Tasks = new List<Task<IProxyServerConnectionManager?>>();

                    foreach (IProxyServerConnectionManager connectionManager in _ipv4ConnectionManagers)
                        ipv4Tasks.Add(CheckConnectivityAsync(connectionManager));

                    foreach (IProxyServerConnectionManager connectionManager in _ipv6ConnectionManagers)
                        ipv6Tasks.Add(CheckConnectivityAsync(connectionManager));

                    IProxyServerConnectionManager?[] ipv4Results = await Task.WhenAll(ipv4Tasks);
                    IProxyServerConnectionManager?[] ipv6Results = await Task.WhenAll(ipv6Tasks);

                    List<IProxyServerConnectionManager> workingIpv4ConnectionManagers = new List<IProxyServerConnectionManager>();
                    List<IProxyServerConnectionManager> workingIpv6ConnectionManagers = new List<IProxyServerConnectionManager>();

                    if (_redundancyOnly)
                    {
                        foreach (IProxyServerConnectionManager connectionManager in _ipv4ConnectionManagers)
                        {
                            foreach (IProxyServerConnectionManager? result in ipv4Results)
                            {
                                if (ReferenceEquals(connectionManager, result))
                                {
                                    workingIpv4ConnectionManagers.Add(result);
                                    break;
                                }
                            }

                            if (workingIpv4ConnectionManagers.Count > 0)
                                break;
                        }

                        foreach (IProxyServerConnectionManager connectionManager in _ipv6ConnectionManagers)
                        {
                            foreach (IProxyServerConnectionManager? result in ipv6Results)
                            {
                                if (ReferenceEquals(connectionManager, result))
                                {
                                    workingIpv6ConnectionManagers.Add(result);
                                    break;
                                }
                            }

                            if (workingIpv6ConnectionManagers.Count > 0)
                                break;
                        }
                    }
                    else
                    {
                        foreach (IProxyServerConnectionManager? result in ipv4Results)
                        {
                            if (result is not null)
                                workingIpv4ConnectionManagers.Add(result);
                        }

                        foreach (IProxyServerConnectionManager? result in ipv6Results)
                        {
                            if (result is not null)
                                workingIpv6ConnectionManagers.Add(result);
                        }
                    }

                    _workingIpv4ConnectionManagers = workingIpv4ConnectionManagers;
                    _workingIpv6ConnectionManagers = workingIpv6ConnectionManagers;
                }
                catch (Exception ex)
                {
                    RaiseError(ex);
                }
                finally
                {
                    try
                    {
                        if (!_disposed)
                            _networkCheckTimer?.Change(NETWORK_CHECK_TIMER_PERIODIC_INTERVAL, Timeout.Infinite);
                    }
                    catch
                    {
                        //timer was disposed concurrently; nothing to reschedule
                    }
                }
            }, null, Timeout.Infinite, Timeout.Infinite);

            _networkCheckTimer.Change(NETWORK_CHECK_TIMER_INITIAL_INTERVAL, Timeout.Infinite);
        }

        #endregion

        #region IDisposable

        volatile bool _disposed;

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
                if (_networkCheckTimer != null)
                    _networkCheckTimer.Dispose();
            }

            _disposed = true;
        }

        #endregion

        #region static

        private static int GetRandomNumber()
        {
            Span<byte> randomBuffer = stackalloc byte[4];
            RandomNumberGenerator.Fill(randomBuffer);

            return BitConverter.ToInt32(randomBuffer) & 0x7FFFFFFF;
        }

        #endregion

        #region private

        private void RaiseError(Exception ex)
        {
            try
            {
                Errors?.Invoke(this, ex);
            }
            catch
            {
                //a throwing subscriber must never fault the timer callback (async void would crash the process)
            }
        }

        private async Task<IProxyServerConnectionManager?> CheckConnectivityAsync(IProxyServerConnectionManager connectionManager)
        {
            Exception? lastException = null;

            foreach (EndPoint connectivityCheckEP in _connectivityCheckEPs)
            {
                try
                {
                    using Socket socket = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return connectionManager.ConnectAsync(connectivityCheckEP, cancellationToken1);
                    }, NETWORK_CHECK_CONNECTION_TIMEOUT);

                    return connectionManager;
                }
                catch (Exception ex)
                {
                    lastException = ex;
                }
            }

            RaiseError(lastException!);
            return null;
        }

        private IProxyServerConnectionManager GetConnectionManager(AddressFamily family)
        {
            IReadOnlyList<IProxyServerConnectionManager> workingConnectionManagers;

            switch (family)
            {
                case AddressFamily.InterNetwork:
                    workingConnectionManagers = _workingIpv4ConnectionManagers;
                    break;

                case AddressFamily.InterNetworkV6:
                    workingConnectionManagers = _workingIpv6ConnectionManagers;
                    break;

                default:
                    throw new NotSupportedException();
            }

            if (workingConnectionManagers.Count == 0)
                throw new SocketException((int)SocketError.NetworkUnreachable);

            if ((workingConnectionManagers.Count == 1) || _redundancyOnly)
                return workingConnectionManagers[0];

            return workingConnectionManagers[GetRandomNumber() % workingConnectionManagers.Count];
        }

        private IProxyServerConnectionManager GetConnectionManagerAnyFamily(out AddressFamily family)
        {
            IReadOnlyList<IProxyServerConnectionManager> ipv4 = _workingIpv4ConnectionManagers;
            IReadOnlyList<IProxyServerConnectionManager> ipv6 = _workingIpv6ConnectionManagers;

            int total = ipv4.Count + ipv6.Count;
            if (total == 0)
                throw new SocketException((int)SocketError.NetworkUnreachable);

            int index = (total == 1) || _redundancyOnly ? 0 : GetRandomNumber() % total;

            if (index < ipv4.Count)
            {
                family = AddressFamily.InterNetwork;
                return ipv4[index];
            }

            family = AddressFamily.InterNetworkV6;
            return ipv6[index - ipv4.Count];
        }

        // Resolves a hostname and returns the validated addresses of the requested family; throws when the name or any answer is local, private or metadata.
        private async Task<List<IPAddress>> ResolveFilteredAsync(DomainEndPoint domain, AddressFamily family, CancellationToken cancellationToken)
        {
            if (HttpProxyServer.IsLocalDestination(domain))
                throw new SocketException((int)SocketError.AccessDenied);

            IPAddress[] addresses = await ResolveHostAsync(domain.Address, cancellationToken);

            List<IPAddress> candidates = new List<IPAddress>();

            foreach (IPAddress address in addresses)
            {
                IPAddress candidate = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

                // any local answer taints the name; do not fall back to the other answers (mixed answers / DNS rebinding)
                if (NetUtilities.IsPrivateIP(candidate))
                    throw new SocketException((int)SocketError.AccessDenied);

                // Partial self-check: the listener endpoint is unknown here, so refuse any address owned by this host's interfaces
                // (a public name pointing at one of our own NICs would loop back into this proxy or reach local services).
                if (IsLocalInterfaceAddress(candidate))
                    throw new SocketException((int)SocketError.AccessDenied);

                if (candidate.AddressFamily == family)
                    candidates.Add(candidate);
            }

            if (candidates.Count == 0)
                throw new SocketException((int)SocketError.HostNotFound);

            return candidates;
        }

        // Refuses an IP literal that belongs to one of this host's network interfaces; other endpoint types are not literals and are handled by name resolution.
        private void ThrowIfLocalInterfaceDestination(EndPoint remoteEP)
        {
            if ((remoteEP is IPEndPoint ipEP) && IsLocalInterfaceAddress(ipEP.Address))
                throw new SocketException((int)SocketError.AccessDenied);
        }

        // A locally resolving child picked for a hostname inside a mixed set never went through the caller's local/private checks
        // (the caller skips them because some other child resolves remotely), so resolve here and refuse local, private and metadata results.
        private async Task<Socket> ConnectResolvedFilteredAsync(IProxyServerConnectionManager connectionManager, AddressFamily family, DomainEndPoint domain, CancellationToken cancellationToken)
        {
            List<IPAddress> candidates = await ResolveFilteredAsync(domain, family, cancellationToken);

            // Bound the work done for one name: only the first few answers are tried, and the whole loop shares one deadline,
            // so a name with many black-holed A/AAAA records cannot hold the caller for (answers x per-attempt timeout).
            using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(ConnectDeadlineMilliseconds);

            SocketException? lastException = null;
            int attempts = Math.Min(candidates.Count, MaxConnectCandidates);

            for (int i = 0; i < attempts; i++)
            {
                try
                {
                    return await connectionManager.ConnectAsync(new IPEndPoint(candidates[i], domain.Port), deadline.Token);
                }
                catch (SocketException ex)
                {
                    lastException = ex;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
                {
                    throw new SocketException((int)SocketError.TimedOut);
                }

                if (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                    throw new SocketException((int)SocketError.TimedOut);
            }

            throw lastException!;
        }

        #endregion

        #region public

        // Hostname resolver used before a locally resolving child connects in a mixed set; replaceable for tests.
        internal Func<string, CancellationToken, Task<IPAddress[]>> ResolveHostAsync { get; set; } = static (host, cancellationToken) => System.Net.Dns.GetHostAddressesAsync(host, cancellationToken);

        // Upper bound on resolved addresses tried by the filtered connect of a locally resolving child in a mixed set; replaceable for tests.
        internal int MaxConnectCandidates { get; set; } = 3;

        // Overall deadline shared by all attempts of the filtered connect; replaceable for tests.
        internal int ConnectDeadlineMilliseconds { get; set; } = NetProxy.DefaultConnectTimeoutMilliseconds;

        // Reports whether an address belongs to one of this host's network interfaces; replaceable for tests.
        internal Func<IPAddress, bool> IsLocalInterfaceAddress { get; set; } = HttpProxyServer.IsLocalInterfaceAddress;

        // Local resolution is safe only when every child resolves locally; otherwise any child may be picked
        // and a hostname resolved here would leak to local DNS / break .onion style routing.
        public bool ResolvesDestinationsLocally
        {
            get
            {
                foreach (IProxyServerConnectionManager connectionManager in _ipv4ConnectionManagers)
                {
                    if (!connectionManager.ResolvesDestinationsLocally)
                        return false;
                }

                foreach (IProxyServerConnectionManager connectionManager in _ipv6ConnectionManagers)
                {
                    if (!connectionManager.ResolvesDestinationsLocally)
                        return false;
                }

                return true;
            }
        }

        public async Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            if ((remoteEP.AddressFamily == AddressFamily.Unspecified) && !ResolvesDestinationsLocally)
            {
                IProxyServerConnectionManager selected = GetConnectionManagerAnyFamily(out AddressFamily selectedFamily);

                // Pass the unresolved name to a remotely resolving manager (e.g. a SOCKS/Tor proxy) so it resolves it remotely.
                if (!selected.ResolvesDestinationsLocally || (remoteEP is not DomainEndPoint domain))
                    return await selected.ConnectAsync(remoteEP, cancellationToken);

                // A locally resolving manager would resolve and connect unfiltered, so validate the resolved addresses first.
                try
                {
                    return await ConnectResolvedFilteredAsync(selected, selectedFamily, domain, cancellationToken);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.HostNotFound)
                {
                    // The randomly chosen family may have no addresses; retry the other family when that manager exists.
                    AddressFamily otherFamily = (selectedFamily == AddressFamily.InterNetwork) ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
                    IReadOnlyList<IProxyServerConnectionManager> other = (otherFamily == AddressFamily.InterNetwork) ? _workingIpv4ConnectionManagers : _workingIpv6ConnectionManagers;
                    if (other.Count == 0)
                        throw;

                    IProxyServerConnectionManager otherManager = other[Random.Shared.Next(other.Count)];
                    if (!otherManager.ResolvesDestinationsLocally)
                        return await otherManager.ConnectAsync(remoteEP, cancellationToken);

                    return await ConnectResolvedFilteredAsync(otherManager, otherFamily, domain, cancellationToken);
                }
            }

            if (remoteEP.AddressFamily == AddressFamily.Unspecified)
            {
                bool ipv4Available = _workingIpv4ConnectionManagers.Count > 0;
                bool ipv6Available = _workingIpv6ConnectionManagers.Count > 0;

                if (ipv4Available && ipv6Available)
                    remoteEP = await remoteEP.GetIPEndPointAsync(cancellationToken: cancellationToken);
                else if (ipv4Available)
                    remoteEP = await remoteEP.GetIPEndPointAsync(AddressFamily.InterNetwork, cancellationToken: cancellationToken);
                else if (ipv6Available)
                    remoteEP = await remoteEP.GetIPEndPointAsync(AddressFamily.InterNetworkV6, cancellationToken: cancellationToken);
                else
                    throw new SocketException((int)SocketError.NetworkUnreachable);
            }

            IProxyServerConnectionManager connectionManager = GetConnectionManager(remoteEP.AddressFamily);

            // In a mixed set the caller only screens literals with IsPrivateIP, so a public address owned by one of this host's NICs would pass;
            // a locally resolving child must not be used to reach it (same self-check as for resolved names).
            if (connectionManager.ResolvesDestinationsLocally && !ResolvesDestinationsLocally)
                ThrowIfLocalInterfaceDestination(remoteEP);

            return await connectionManager.ConnectAsync(remoteEP, cancellationToken);
        }

        public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
        {
            return GetBindHandlerAsync(family, preferLocalAddress: null);
        }

        // Forwards the preferred local address to the selected child so a locally binding child (Default) can honour it.
        public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family, IPAddress? preferLocalAddress)
        {
            return GetConnectionManager(family).GetBindHandlerAsync(family, preferLocalAddress);
        }

        public async Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
        {
            IProxyServerConnectionManager selected = GetConnectionManager(localEP.AddressFamily);
            IProxyServerUdpAssociateHandler handler = await selected.GetUdpAssociateHandlerAsync(localEP);

            // In a mixed set the SOCKS server passes hostnames through unresolved (and only checks the name), so a locally resolving child
            // would resolve and send unfiltered; validate the resolved addresses first.
            if (selected.ResolvesDestinationsLocally && !ResolvesDestinationsLocally)
                return new FilteringUdpAssociateHandler(this, handler, localEP.AddressFamily);

            return handler;
        }

        #endregion

        #region nested

        private sealed class FilteringUdpAssociateHandler : IProxyServerUdpAssociateHandler
        {
            readonly LoadBalancingProxyServerConnectionManager _owner;
            readonly IProxyServerUdpAssociateHandler _inner;
            readonly AddressFamily _family;
            readonly Dictionary<string, LinkedListNode<(string Key, List<IPAddress>? Candidates, long ExpiresTick)>> _resolvedDestinations = new Dictionary<string, LinkedListNode<(string Key, List<IPAddress>? Candidates, long ExpiresTick)>>(StringComparer.OrdinalIgnoreCase);
            readonly LinkedList<(string Key, List<IPAddress>? Candidates, long ExpiresTick)> _resolvedOrder = new LinkedList<(string Key, List<IPAddress>? Candidates, long ExpiresTick)>();
            const int MaxCachedDestinations = 256;
            const int NegativeResolveTtlMs = 30000;

            public FilteringUdpAssociateHandler(LoadBalancingProxyServerConnectionManager owner, IProxyServerUdpAssociateHandler inner, AddressFamily family)
            {
                _owner = owner;
                _inner = inner;
                _family = family;
            }

            public bool ResolvesDomainDestinationsLocally
            { get { return true; } }

            public void Dispose()
            {
                _inner.Dispose();
            }

            public async Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                if (remoteEP is not DomainEndPoint domain)
                {
                    _owner.ThrowIfLocalInterfaceDestination(remoteEP);
                    return await _inner.SendToAsync(buffer, remoteEP, cancellationToken);
                }

                List<IPAddress> candidates = await GetFilteredCandidatesAsync(domain, cancellationToken);

                SocketException? lastException = null;
                int attempts = Math.Min(candidates.Count, _owner.MaxConnectCandidates);

                for (int i = 0; i < attempts; i++)
                {
                    try
                    {
                        return await _inner.SendToAsync(buffer, new IPEndPoint(candidates[i], domain.Port), cancellationToken);
                    }
                    catch (SocketException ex)
                    {
                        lastException = ex;
                    }
                }

                throw lastException!;
            }

            async Task<List<IPAddress>> GetFilteredCandidatesAsync(DomainEndPoint domain, CancellationToken cancellationToken)
            {
                string key = domain.Address + "#" + domain.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

                lock (_resolvedDestinations)
                {
                    if (_resolvedDestinations.TryGetValue(key, out LinkedListNode<(string Key, List<IPAddress>? Candidates, long ExpiresTick)>? node))
                    {
                        if ((node.Value.Candidates is null) && (node.Value.ExpiresTick > 0) && (Environment.TickCount64 >= node.Value.ExpiresTick))
                        {
                            _resolvedOrder.Remove(node);
                            _resolvedDestinations.Remove(key);
                        }
                        else
                        {
                            _resolvedOrder.Remove(node);
                            _resolvedOrder.AddFirst(node);
                            if (node.Value.Candidates is null)
                                throw new SocketException((int)SocketError.AccessDenied);

                            return node.Value.Candidates;
                        }
                    }
                }

                List<IPAddress> candidates;
                try
                {
                    candidates = await _owner.ResolveFilteredAsync(domain, _family, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (SocketException)
                {
                    CacheFilteredDestination(key, null);
                    throw;
                }

                CacheFilteredDestination(key, candidates);
                return candidates;
            }

            void CacheFilteredDestination(string key, List<IPAddress>? candidates)
            {
                lock (_resolvedDestinations)
                {
                    if (_resolvedDestinations.ContainsKey(key))
                        return;

                    while (_resolvedDestinations.Count >= MaxCachedDestinations)
                    {
                        LinkedListNode<(string Key, List<IPAddress>? Candidates, long ExpiresTick)> last = _resolvedOrder.Last!;
                        _resolvedOrder.RemoveLast();
                        _resolvedDestinations.Remove(last.Value.Key);
                    }

                    long expires = (candidates is null) ? Environment.TickCount64 + NegativeResolveTtlMs : 0;
                    _resolvedDestinations[key] = _resolvedOrder.AddFirst((key, candidates, expires));
                }
            }

            public Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
            {
                return _inner.ReceiveFromAsync(buffer, cancellationToken);
            }
        }

        #endregion
    }
}
