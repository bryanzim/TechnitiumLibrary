/*
Technitium Library
Copyright (C) 2021  Shreyas Zare (shreyas@technitium.com)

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
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.BitTorrent
{
    class HttpTrackerClient : TrackerClient
    {
        #region variables

        internal const int MaxAnnounceResponseLength = 8 * 1024 * 1024;

        #endregion

        #region constructor

        public HttpTrackerClient(Uri trackerURI, byte[] infoHash, TrackerClientID clientID, int customUpdateInterval = 0)
            : base(trackerURI, infoHash, clientID, customUpdateInterval)
        { }

        #endregion

        #region private

        // Compact peer lists are otherwise bounded only by the HTTP body cap (~1.4M endpoints).
        internal const int MaxPeers = 2000;

        // Without an explicit proxy, UseProxy must be off or SocketsHttpHandler would route through the
        // system/environment proxy and bypass the tracker host policy enforced in ConnectCallback.
        internal static SocketsHttpHandler CreateHandler(NetProxy proxy)
        {
            SocketsHttpHandler handler = new SocketsHttpHandler();
            handler.UseProxy = proxy is not null;
            handler.Proxy = proxy;
            return handler;
        }

        // True when the request is not tunneled through the proxy: no proxy at all, or the destination is on its bypass list.
        internal static bool ConnectsDirectly(NetProxy proxy, Uri trackerUri)
        {
            if (proxy is null)
                return true;

            if (trackerUri is null)
                return false;

            try
            {
                return proxy.IsBypassed(trackerUri);
            }
            catch (Exception)
            {
                return false;
            }
        }

        internal static Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> CreateFilteredConnectCallback(Func<string, CancellationToken, Task<IPAddress[]>> resolver = null)
        {
            return async (context, cancellationToken) => await ConnectFilteredAsync(context.DnsEndPoint, resolver, cancellationToken).ConfigureAwait(false);
        }

        internal static async Task<Stream> ConnectFilteredAsync(DnsEndPoint dns, Func<string, CancellationToken, Task<IPAddress[]>> resolver, CancellationToken cancellationToken)
        {
            resolver ??= (host, token) => System.Net.Dns.GetHostAddressesAsync(host, token);

            {
                // Name/literal policy first (no DNS), then resolve once, validate every result, and connect to those same addresses.
                await EnsureTrackerHostAllowedAsync(dns.Host, resolveHostnames: false, cancellationToken).ConfigureAwait(false);

                IPAddress[] addresses;
                if (IPAddress.TryParse(dns.Host, out IPAddress literal))
                {
                    addresses = new[] { literal };
                }
                else
                {
                    addresses = await resolver(dns.Host, cancellationToken).ConfigureAwait(false);

                    if (!AreTrackerAddressesAllowed(addresses))
                        throw new TrackerClientException("Tracker URI host is not allowed.");
                }

                foreach (IPAddress address in addresses)
                {
                    if (IsDiscardedPeerAddress(address))
                        continue;

                    Socket socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(address, dns.Port), cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                    }
                }

                throw new TrackerClientException("Tracker URI host is not allowed.");
            }
        }

        internal static void ParseCompactPeersIPv4(byte[] data, List<IPEndPoint> peers)
        {
            if ((data == null) || (peers == null))
                return;

            byte[] ipBuffer = new byte[4];
            byte[] portBuffer = new byte[2];

            for (int i = 0; i + 6 <= data.Length; i += 6)
            {
                if (peers.Count >= MaxPeers)
                    return;

                Buffer.BlockCopy(data, i, ipBuffer, 0, 4);
                Buffer.BlockCopy(data, i + 4, portBuffer, 0, 2);
                Array.Reverse(portBuffer);

                AddCompactPeer(new IPAddress(ipBuffer), BitConverter.ToUInt16(portBuffer, 0), peers);
            }
        }

        internal static void ParseCompactPeersIPv6(byte[] data, List<IPEndPoint> peers)
        {
            if ((data == null) || (peers == null))
                return;

            byte[] ipBuffer = new byte[16];
            byte[] portBuffer = new byte[2];

            for (int i = 0; i + 18 <= data.Length; i += 18)
            {
                if (peers.Count >= MaxPeers)
                    return;

                Buffer.BlockCopy(data, i, ipBuffer, 0, 16);
                Buffer.BlockCopy(data, i + 16, portBuffer, 0, 2);
                Array.Reverse(portBuffer);

                AddCompactPeer(new IPAddress(ipBuffer), BitConverter.ToUInt16(portBuffer, 0), peers);
            }
        }

        internal static bool TryAddPeer(string ip, long port, List<IPEndPoint> peers)
        {
            if ((peers == null) || (ip == null) || (port < 1) || (port > 65535) || (peers.Count >= MaxPeers))
                return false;

            if (!IPAddress.TryParse(ip, out IPAddress address))
                return false;

            if (IsDiscardedPeer(address, (int)port))
                return false;

            peers.Add(new IPEndPoint(address, (int)port));
            return true;
        }

        internal static void AddDictionaryPeers(List<Bencoding> peerList, List<IPEndPoint> peers)
        {
            if ((peerList == null) || (peers == null))
                return;

            foreach (Bencoding peerObj in peerList)
            {
                if (peers.Count >= MaxPeers)
                    return;

                try
                {
                    if ((peerObj == null) || (peerObj.Type != BencodingType.Dictionary))
                        continue;

                    Dictionary<string, Bencoding> peer = peerObj.ValueDictionary;
                    if (peer == null)
                        continue;

                    if (!peer.TryGetValue("ip", out Bencoding ip) || (ip == null) || (ip.Type != BencodingType.String))
                        continue;

                    if (!peer.TryGetValue("port", out Bencoding port) || (port == null) || (port.Type != BencodingType.Integer))
                        continue;

                    TryAddPeer(ip.ValueString, port.ValueInteger, peers);
                }
                catch
                {
                    continue;
                }
            }
        }

        // The announced client address is only meaningful (and safe to reveal) on a direct connection. Behind a proxy the local address is an internal one,
        // and sending it would disclose the host's address to the tracker and to anyone observing the announce; the tracker then uses the address it sees.
        internal static string GetClientAddressQuery(IPEndPoint clientEP, bool useProxy)
        {
            if (useProxy || (clientEP is null))
                return string.Empty;

            switch (clientEP.Address.ToString())
            {
                case "0.0.0.0":
                case "127.0.0.1":
                case "::":
                case "::1":
                    return string.Empty;

                default:
                    if (clientEP.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                        return "&ipv6=" + clientEP.Address.ToString();
                    else
                        return "&ip=" + clientEP.Address.ToString();
            }
        }

        internal static void ApplyAnnounceIntervals(Dictionary<string, Bencoding> fields, ref int interval, ref int minInterval)
        {
            if (fields == null)
                return;

            if (fields.TryGetValue("interval", out Bencoding intervalValue) && (intervalValue != null) && (intervalValue.Type == BencodingType.Integer))
                interval = ClampInterval(intervalValue.ValueInteger);

            if (fields.TryGetValue("min interval", out Bencoding minIntervalValue) && (minIntervalValue != null) && (minIntervalValue.Type == BencodingType.Integer))
                minInterval = ClampInterval(minIntervalValue.ValueInteger);
        }

        static void AddCompactPeer(IPAddress address, int port, List<IPEndPoint> peers)
        {
            if ((peers.Count >= MaxPeers) || IsDiscardedPeer(address, port))
                return;

            peers.Add(new IPEndPoint(address, port));
        }

        #endregion

        #region protected

        protected override async Task UpdateTrackerAsync(TrackerClientEvent @event, IPEndPoint clientEP)
        {
            string queryString;

            string separator = _trackerURI.AbsoluteUri.Contains('?') ? "&" : "?";

            queryString = separator + "info_hash=" + PercentEncode(_infoHash) +
                          "&peer_id=" + PercentEncode(_clientID.PeerID);

            queryString += GetClientAddressQuery(clientEP, _proxy is not null);

            queryString += "&port=" + clientEP.Port +
                        "&uploaded=0&downloaded=0&left=0&corrupt=0" +
                        "&key=" + BitConverter.ToString(_clientID.ClientKey).Replace("-", "");

            switch (@event)
            {
                case TrackerClientEvent.Started:
                    queryString += "&event=started";
                    break;

                case TrackerClientEvent.Stopped:
                    queryString += "&event=stopped";
                    break;

                case TrackerClientEvent.Completed:
                    queryString += "&event=completed";
                    break;
            }

            queryString += "&numwant=" + _clientID.NumWant;

            if (_clientID.Compact)
                queryString += "&compact=1";
            else
                queryString += "&compact=0";

            if (_clientID.NoPeerID)
                queryString += "&no_peer_id=1";

            // A proxy-bypassed tracker is connected directly (not via the proxy), so it needs the same local resolve+filter as no proxy.
            bool direct = ConnectsDirectly(_proxy, _trackerURI);

            await EnsureTrackerHostAllowedAsync(_trackerURI.DnsSafeHost, resolveHostnames: direct);

            SocketsHttpHandler handler = CreateHandler(_proxy);
            handler.AllowAutoRedirect = false;
            handler.AutomaticDecompression = GetDecompressionMethods(_clientID.HttpAcceptEncoding);

            // ConnectCallback only sees the destination on a direct connect. With a (non-bypassed) proxy it sees the proxy hop.
            if (direct)
                handler.ConnectCallback = CreateFilteredConnectCallback();

            using (HttpClient httpClient = new HttpClient(handler))
            {
                httpClient.Timeout = TimeSpan.FromMilliseconds(30000); //30 sec timeout
                httpClient.MaxResponseContentBufferSize = MaxAnnounceResponseLength;

                httpClient.DefaultRequestHeaders.Add("user-agent", _clientID.HttpUserAgent);

                using (Stream responseStream = new MemoryStream(await httpClient.GetByteArrayAsync(_trackerURI.AbsoluteUri + queryString), false))
                {
                    Bencoding x = Bencoding.Decode(responseStream);
                    if (x is null)
                        throw new TrackerClientException("Invalid data received from tracker. Expected bencoded dictionary.");

                    if (x.Type != BencodingType.Dictionary)
                        throw new TrackerClientException("Invalid data received from tracker. Expected bencoded dictionary.");

                    if (x.ValueDictionary.TryGetValue("failure reason", out Bencoding failure))
                        throw new TrackerClientException("Tracker returned: " + FormatTrackerFailureReason(failure));

                    _peers.Clear();
                    ApplyAnnounceIntervals(x.ValueDictionary, ref _interval, ref _minInterval);

                    foreach (var item in x.ValueDictionary)
                    {
                        switch (item.Key)
                        {
                            case "peers":
                                switch (item.Value.Type)
                                {
                                    case BencodingType.String:
                                        ParseCompactPeersIPv4(item.Value.Value as byte[], _peers);
                                        break;

                                    case BencodingType.List:
                                        AddDictionaryPeers(item.Value.ValueList, _peers);
                                        break;
                                }
                                break;

                            case "peers_ipv6":
                            case "peers6":
                                switch (item.Value.Type)
                                {
                                    case BencodingType.String:
                                        ParseCompactPeersIPv6(item.Value.Value as byte[], _peers);
                                        break;
                                }
                                break;

                            case "complete":
                                if (item.Value.Type == BencodingType.Integer)
                                    _seeders = ClampTrackerCount(item.Value.ValueInteger);
                                break;

                            case "incomplete":
                                if (item.Value.Type == BencodingType.Integer)
                                    _leachers = ClampTrackerCount(item.Value.ValueInteger);
                                break;
                        }
                    }
                }
            }
        }

        static DecompressionMethods GetDecompressionMethods(string acceptEncoding)
        {
            if (string.IsNullOrEmpty(acceptEncoding))
                return DecompressionMethods.None;

            DecompressionMethods methods = DecompressionMethods.None;

            if (acceptEncoding.Contains("gzip", StringComparison.OrdinalIgnoreCase))
                methods |= DecompressionMethods.GZip;

            if (acceptEncoding.Contains("deflate", StringComparison.OrdinalIgnoreCase))
                methods |= DecompressionMethods.Deflate;

            if (acceptEncoding.Contains("br", StringComparison.OrdinalIgnoreCase))
                methods |= DecompressionMethods.Brotli;

            return methods;
        }

        static string PercentEncode(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 3);

            foreach (byte value in data)
                sb.Append('%').Append(value.ToString("X2"));

            return sb.ToString();
        }

        #endregion
    }
}