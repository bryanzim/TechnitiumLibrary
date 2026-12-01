/*
Technitium Library
Copyright (C) 2020  Shreyas Zare (shreyas@technitium.com)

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
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.BitTorrent
{
    public enum TrackerClientEvent
    {
        None = 0,
        Completed = 1,
        Started = 2,
        Stopped = 3
    }

    public abstract class TrackerClient : IDisposable
    {
        #region variables

        protected Uri _trackerURI;

        protected byte[] _infoHash;
        protected TrackerClientID _clientID;

        int _customUpdateInterval;

        protected int _interval;
        protected int _minInterval = 30;

        protected NetProxy _proxy;

        protected int _leachers;
        protected int _seeders;
        protected List<IPEndPoint> _peers;

        IPEndPoint _lastClientEP;
        DateTime _lastUpdated;
        Exception _lastException;
        bool _isUpdating = false;
        int _retriesDone;

        readonly object _isUpdatingLock = new object();

        #endregion

        #region constructor

        protected TrackerClient(Uri trackerURI, byte[] infoHash, TrackerClientID clientID, int customUpdateInterval)
        {
            ArgumentNullException.ThrowIfNull(trackerURI);
            ArgumentNullException.ThrowIfNull(infoHash);
            ArgumentNullException.ThrowIfNull(clientID);

            if (infoHash.Length != InfoHashLength)
                throw new ArgumentException("Info hash must be " + InfoHashLength + " bytes.", nameof(infoHash));

            if ((clientID.PeerID is null) || (clientID.PeerID.Length != TrackerClientID.PeerIDLength))
                throw new ArgumentException("Client ID peer ID must be " + TrackerClientID.PeerIDLength + " bytes.", nameof(clientID));

            if ((clientID.ClientKey is null) || (clientID.ClientKey.Length != TrackerClientID.ClientKeyLength))
                throw new ArgumentException("Client ID client key must be " + TrackerClientID.ClientKeyLength + " bytes.", nameof(clientID));

            _trackerURI = trackerURI;

            _infoHash = infoHash;
            _clientID = clientID;

            _customUpdateInterval = customUpdateInterval;

            _peers = new List<IPEndPoint>();

            ScheduleUpdateNow();
        }

        #endregion

        #region IDisposable

        protected bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                if (_lastClientEP != null)
                {
                    // Observe failures so an unobserved Stopped announce cannot crash the process; do not await Dispose.
                    _ = UpdateAsync(TrackerClientEvent.Stopped, _lastClientEP).ContinueWith(
                        static t => { _ = t.Exception; },
                        System.Threading.CancellationToken.None,
                        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }
            }

            _disposed = true;
        }

        public void Dispose()
        {
            Dispose(true);
        }

        #endregion

        #region static

        public static TrackerClient Create(Uri trackerURI, byte[] infoHash, TrackerClientID clientID, int customUpdateInterval = 0)
        {
            if (!IsAllowedTrackerUri(trackerURI))
                throw new TrackerClientException("Tracker URI host is not allowed.");

            switch (trackerURI.Scheme)
            {
                case "udp":
                    return new UdpTrackerClient(trackerURI, infoHash, clientID, customUpdateInterval);

                case "http":
                case "https":
                    return new HttpTrackerClient(trackerURI, infoHash, clientID, customUpdateInterval);

                default:
                    throw new TrackerClientException("Tracker client only supports HTTP & UDP protocols.");
            }
        }

        internal const int InfoHashLength = 20;

        internal const int MinAnnounceIntervalSeconds = 30;
        internal const int MaxAnnounceIntervalSeconds = 3600;

        // Hostile trackers must not force sub-second announces or multi-year silence.
        internal static int ClampInterval(long interval)
        {
            if (interval < MinAnnounceIntervalSeconds)
                return MinAnnounceIntervalSeconds;

            if (interval > MaxAnnounceIntervalSeconds)
                return MaxAnnounceIntervalSeconds;

            return (int)interval;
        }

        internal static bool IsAllowedTrackerUri(Uri trackerUri)
        {
            if (trackerUri is null)
                return false;

            switch (trackerUri.Scheme)
            {
                case "udp":
                case "http":
                case "https":
                    break;

                default:
                    return false;
            }

            string host = trackerUri.DnsSafeHost;
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
                return false;

            if (IPAddress.TryParse(host, out IPAddress address))
                return !IsDiscardedPeerAddress(address);

            return true; // hostname; resolve-time filter applies before connect
        }

        internal static bool AreTrackerAddressesAllowed(IEnumerable<IPAddress> addresses)
        {
            if (addresses is null)
                return false;

            bool sawAddress = false;
            foreach (IPAddress address in addresses)
            {
                if (address is null)
                    continue;

                sawAddress = true;
                if (IsDiscardedPeerAddress(address))
                    return false;
            }

            return sawAddress;
        }

        internal static Task EnsureTrackerHostAllowedAsync(string host, CancellationToken cancellationToken = default)
        {
            return EnsureTrackerHostAllowedAsync(host, resolveHostnames: true, cancellationToken);
        }

        // When a proxy is configured, skip local DNS for hostnames so names do not leak past SOCKS/Tor.
        internal static async Task EnsureTrackerHostAllowedAsync(string host, bool resolveHostnames, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new TrackerClientException("Tracker URI host is not allowed.");

            host = host.Trim().TrimEnd('.');
            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
                throw new TrackerClientException("Tracker URI host is not allowed.");

            if (IPAddress.TryParse(host, out IPAddress literal))
            {
                if (IsDiscardedPeerAddress(literal))
                    throw new TrackerClientException("Tracker URI host is not allowed.");

                return;
            }

            if (!resolveHostnames)
            {
                //names are resolved remotely by the proxy, so the resolved-address filter cannot run: reject names that denote the local machine/network, a metadata service, or a wildcard-DNS embedded private/metadata address
                if (HttpProxyServer.IsLocalDestination(host))
                    throw new TrackerClientException("Tracker URI host is not allowed.");

                return;
            }

            IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            if (!AreTrackerAddressesAllowed(addresses))
                throw new TrackerClientException("Tracker URI host is not allowed.");
        }

        internal static string FormatTrackerFailureReason(Bencoding failure)
        {
            if ((failure is null) || (failure.Type != BencodingType.String) || (failure.ValueString is null))
                return "unknown failure";

            string text = failure.ValueString;
            if (text.Length > 256)
                text = text.Substring(0, 256);

            Span<char> buffer = text.ToCharArray();
            for (int i = 0; i < buffer.Length; i++)
            {
                if ((buffer[i] < 0x20) || (buffer[i] == 0x7F))
                    buffer[i] = ' ';
            }

            return new string(buffer);
        }

        // Shared HTTP/UDP peer policy: reject port 0, loopback, unspecified, multicast, broadcast, and other special-use.
        internal static bool IsDiscardedPeer(IPAddress address, int port)
        {
            if ((port < 1) || (port > 65535))
                return true;

            return IsDiscardedPeerAddress(address);
        }

        internal static bool IsDiscardedPeerAddress(IPAddress address)
        {
            if (address is null)
                return true;

            if (address.IsIPv4MappedToIPv6)
                return IsDiscardedPeerAddress(address.MapToIPv4());

            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast))
                return true;

            if (NetUtilities.IsPrivateIP(address))
                return true;

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] bytes = address.GetAddressBytes();
                if ((bytes[0] & 0xFF) == 0xFF) // multicast ff00::/8
                    return true;
            }

            return false;
        }

        // True for an address that must not be announced to a tracker: unspecified, loopback, broadcast and every private/special-use range.
        internal static bool IsPrivateClientAddress(IPAddress address)
        {
            if (address is null)
                return true;

            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(address))
                return true;

            return NetUtilities.IsPrivateIP(address);
        }

        internal static int ClampTrackerCount(long value)
        {
            if (value < 0)
                return 0;

            if (value > int.MaxValue)
                return int.MaxValue;

            return (int)value;
        }

        #endregion

        #region private

        private int GetUpdateInterval()
        {
            if (_customUpdateInterval > 0)
                return _customUpdateInterval;

            // A successful announce that omits interval must not hot-loop at 0 seconds.
            if (_interval < MinAnnounceIntervalSeconds)
                return MinAnnounceIntervalSeconds;

            return _interval;
        }

        #endregion

        #region public

        public void ScheduleUpdateNow()
        {
            lock (_isUpdatingLock)
            {
                if (_isUpdating)
                    return;
            }

            _lastUpdated = DateTime.UtcNow.AddSeconds(GetUpdateInterval() * -1);
        }

        public TimeSpan NextUpdateIn()
        {
            return _lastUpdated.AddSeconds(GetUpdateInterval()) - DateTime.UtcNow;
        }

        public async Task UpdateAsync(TrackerClientEvent @event, IPEndPoint clientEP)
        {
            lock (_isUpdatingLock)
            {
                if (_isUpdating)
                    return;

                _isUpdating = true;
            }

            try
            {
                await UpdateTrackerAsync(@event, clientEP);

                _lastException = null;
                _retriesDone = 0;
            }
            catch (Exception ex)
            {
                if (ex.InnerException == null)
                    _lastException = ex;
                else
                    _lastException = ex.InnerException;

                _retriesDone++;
                _interval = _minInterval;

                throw;
            }
            finally
            {
                _lastClientEP = clientEP;
                _lastUpdated = DateTime.UtcNow;

                lock (_isUpdatingLock)
                {
                    _isUpdating = false;
                }
            }
        }

        protected abstract Task UpdateTrackerAsync(TrackerClientEvent @event, IPEndPoint clientEP);

        public override bool Equals(object obj)
        {
            TrackerClient c = obj as TrackerClient;

            if (c == null)
                return false;

            if (!_trackerURI.Equals(c._trackerURI))
                return false;

            for (int i = 0; i < 20; i++)
                if (_infoHash[i] != c._infoHash[i])
                    return false;

            return true;
        }

        public override int GetHashCode()
        {
            HashCode hash = new HashCode();
            hash.Add(_trackerURI);
            hash.AddBytes(_infoHash);
            return hash.ToHashCode();
        }

        #endregion

        #region properties

        public Uri TrackerUri
        { get { return _trackerURI; } }

        public byte[] InfoHash
        { get { return _infoHash; } }

        public TrackerClientID ClientID
        { get { return _clientID; } }

        public int CustomUpdateInterval
        {
            get { return _customUpdateInterval; }
            set { _customUpdateInterval = value; }
        }

        public int Interval
        { get { return _interval; } }

        public int MinimumInterval
        { get { return _minInterval; } }

        public int Leachers
        { get { return _leachers; } }

        public int Seeders
        { get { return _seeders; } }

        public List<IPEndPoint> Peers
        { get { return _peers; } }

        public IPEndPoint LastClientEP
        { get { return _lastClientEP; } }

        public DateTime LastUpdated
        { get { return _lastUpdated; } }

        public Exception LastException
        { get { return _lastException; } }

        public bool IsUpdating
        {
            get
            {
                lock (_isUpdatingLock)
                {
                    return _isUpdating;
                }
            }
        }

        public int RetriesDone
        { get { return _retriesDone; } }

        public NetProxy Proxy
        {
            get { return _proxy; }
            set { _proxy = value; }
        }

        #endregion
    }
}
