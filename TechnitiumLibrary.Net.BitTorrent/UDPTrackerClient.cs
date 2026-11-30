/*
Technitium Library
Copyright (C) 2024  Shreyas Zare (shreyas@technitium.com)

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
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.BitTorrent
{
    class UdpTrackerClient : TrackerClient
    {
        #region variables

        byte[] _connectionId = null;
        readonly byte[] _transactionID = new byte[4];
        DateTime _connectionIdExpires = DateTime.UtcNow;

        const int TIMEOUT = 15000;
        internal const int MaxPeers = HttpTrackerClient.MaxPeers;

        #endregion

        #region constructor

        public UdpTrackerClient(Uri trackerURI, byte[] infoHash, TrackerClientID clientID, int customUpdateInterval = 0)
            : base(trackerURI, infoHash, clientID, customUpdateInterval)
        {
            if ((trackerURI.Scheme == "udp") && (trackerURI.Port == -1))
                _trackerURI = new Uri("udp://" + trackerURI.Host + ":80" + trackerURI.AbsolutePath);
        }

        #endregion

        #region private

        private async Task<byte[]> GetConnectionIdAsync(Socket udpSocket, SocksProxyUdpAssociateHandler proxyHandler, EndPoint trackerEP, byte[] transactionID)
        {
            //Connection_id 64bit 0x41727101980 + action 32bit + transaction_id 32bit (random)
            byte[] request = new byte[] { 0x0, 0x0, 0x4, 0x17, 0x27, 0x10, 0x19, 0x80, 0x0, 0x0, 0x0, 0x0, transactionID[0], transactionID[1], transactionID[2], transactionID[3] };
            byte[] response = new byte[128];
            int responseLength;

            if (_proxy == null)
                responseLength = await udpSocket.UdpQueryAsync(request, response, (IPEndPoint)trackerEP, TIMEOUT, 3, true, received => IsTrackerDatagram(response, received, transactionID, 0));
            else
                responseLength = await proxyHandler.UdpQueryAsync(request, response, trackerEP, TIMEOUT, 3, true, received => IsTrackerDatagram(response, received, transactionID, 0));

            ThrowIfTrackerError(response, responseLength);

            //check response length
            if (responseLength < 16)
                throw new TrackerClientException("Invalid response received for connection request.");

            //check transaction id
            for (int j = 0; j < 4; j++)
                if (response[4 + j] != transactionID[j])
                    throw new TrackerClientException("Invalid transaction id received for connection request.");

            //check action
            for (int j = 0; j < 4; j++)
                if (response[j] != 0)
                    throw new TrackerClientException("Invalid action received for connection request.");

            byte[] connectionID = new byte[8];

            Buffer.BlockCopy(response, 8, connectionID, 0, 8);

            return connectionID;
        }

        private async Task<byte[]> GetAnnounceResponseAsync(Socket udpSocket, SocksProxyUdpAssociateHandler proxyHandler, EndPoint trackerEP, byte[] transactionID, byte[] connectionID, TrackerClientEvent @event, IPEndPoint clientEP)
        {
            byte[] request = new byte[98];
            {
                //connection_id 64bit
                Buffer.BlockCopy(connectionID, 0, request, 0, 8);

                //action 32bit
                request[11] = 1;

                //transaction_id 32bit
                Buffer.BlockCopy(transactionID, 0, request, 12, 4);

                //info_hash 20 bytes
                Buffer.BlockCopy(_infoHash, 0, request, 16, 20);

                //peer_id 20 bytes
                Buffer.BlockCopy(_clientID.PeerID, 0, request, 36, 20);

                //downloaded 64bit
                //left 64bit
                //uploaded 64bit

                //event 32bit
                request[83] = Convert.ToByte(@event);

                //ip address 32bit
                WriteClientAddress(request, clientEP, _proxy is not null);

                //key 32bit
                Buffer.BlockCopy(_clientID.ClientKey, 0, request, 88, 4);

                //num_want
                byte[] numWant = BitConverter.GetBytes(_clientID.NumWant);
                Array.Reverse(numWant);
                Buffer.BlockCopy(numWant, 0, request, 92, 4);

                //port 16bit
                byte[] portBuffer = BitConverter.GetBytes(clientEP.Port);
                Array.Reverse(portBuffer);
                Buffer.BlockCopy(portBuffer, 2, request, 96, 2);
            }

            byte[] buffer = new byte[GetAnnounceResponseBufferSize(_clientID.NumWant)];
            int bytesReceived;

            if (_proxy == null)
                bytesReceived = await udpSocket.UdpQueryAsync(request, buffer, (IPEndPoint)trackerEP, TIMEOUT, 3, true, received => IsTrackerDatagram(buffer, received, transactionID, 1));
            else
                bytesReceived = await proxyHandler.UdpQueryAsync(request, buffer, trackerEP, TIMEOUT, 3, true, received => IsTrackerDatagram(buffer, received, transactionID, 1));

            ThrowIfTrackerError(buffer, bytesReceived);

            //check response length
            if (bytesReceived < 20)
                throw new TrackerClientException("Invalid response received for announce request.");

            //check response transaction id
            for (int j = 0; j < 4; j++)
                if (buffer[4 + j] != transactionID[j])
                    throw new TrackerClientException("Invalid transaction id received for announce request.");

            //check response action
            if (buffer[3] != 1)
                throw new TrackerClientException("Invalid action received for announce request.");

            byte[] response = new byte[bytesReceived];
            Buffer.BlockCopy(buffer, 0, response, 0, bytesReceived);
            return response;
        }

        // The ip address field of the announce request stays zero (the tracker uses the source address it sees) when the request goes through a proxy,
        // so the host's own address is not disclosed. It is also zero for unspecified and loopback addresses and for IPv6.
        internal static void WriteClientAddress(byte[] request, IPEndPoint clientEP, bool useProxy)
        {
            if (useProxy || (clientEP is null) || (clientEP.Address.AddressFamily != AddressFamily.InterNetwork))
                return;

            switch (clientEP.Address.ToString())
            {
                case "0.0.0.0":
                case "127.0.0.1":
                    break;

                default:
                    Buffer.BlockCopy(clientEP.Address.GetAddressBytes(), 0, request, 84, 4);
                    break;
            }
        }

        // Windows reports an ICMP port-unreachable as a ConnectionReset on a later receive of an unconnected UDP socket, which would abort the announce.
        internal static Socket CreateTrackerSocket(AddressFamily addressFamily)
        {
            Socket socket = new Socket(addressFamily, SocketType.Dgram, ProtocolType.Udp);

            try
            {
                UdpSocketHelper.TryDisableConnectionReset(socket);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        // Resolves the tracker host once and requires every returned address to be allowed (not only the first one), so a name that also
        // answers with a loopback/private address is rejected instead of being filtered only when that address happens to be selected.
        internal static async Task<IPEndPoint> ResolveTrackerEndPointAsync(string host, int port, Func<string, Task<IPAddress[]>> resolver = null)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new TrackerClientException("Tracker URI host is not allowed.");

            IPAddress[] addresses;

            if (IPAddress.TryParse(host, out IPAddress literal))
            {
                addresses = new[] { literal };
            }
            else
            {
                resolver ??= name => System.Net.Dns.GetHostAddressesAsync(name);
                addresses = await resolver(host);
            }

            if (!AreTrackerAddressesAllowed(addresses))
                throw new TrackerClientException("Tracker URI host is not allowed.");

            foreach (IPAddress address in addresses)
            {
                if (address is not null)
                    return new IPEndPoint(address, port);
            }

            throw new TrackerClientException("Tracker URI host is not allowed.");
        }

        static bool IsTrackerDatagram(byte[] response, int received, byte[] transactionID, byte expectedAction)
        {
            if (received < 8)
                return false;

            for (int j = 0; j < 4; j++)
            {
                if (response[4 + j] != transactionID[j])
                    return false;
            }

            return (response[3] == expectedAction) || (response[3] == 3);
        }

        internal static void ThrowIfTrackerError(byte[] buffer, int length)
        {
            if ((length < 8) || (buffer[0] != 0) || (buffer[1] != 0) || (buffer[2] != 0) || (buffer[3] != 3))
                return;

            //the message is attacker-controlled: truncate and strip control characters the same way as the HTTP tracker failure reason
            string message = length > 8
                ? TrackerClient.FormatTrackerFailureReason(new Bencoding(BencodingType.String, buffer.AsSpan(8, Math.Min(length - 8, 256)).ToArray()))
                : "";

            if (message.Trim().Length == 0)
                message = "Tracker returned an error.";

            throw new TrackerClientException(message);
        }

        internal const int MaxAnnounceResponseBytes = 64 * 1024;

        internal static int GetAnnounceResponseBufferSize(int numWant)
        {
            const int headerBytes = 20;
            const int peerBytes = 6;
            const int minimumBytes = 1024;

            if (numWant < 0)
                numWant = 0;

            long size = headerBytes + ((long)peerBytes * numWant);
            if (size < minimumBytes)
                size = minimumBytes;

            if (size > MaxAnnounceResponseBytes)
                return MaxAnnounceResponseBytes;

            return (int)size;
        }

        internal static void ParseAnnouncePeers(byte[] response, int responseLength, List<IPEndPoint> peers)
        {
            // BEP 15 action 1 peers are 6-byte IPv4 even when the tracker was reached over IPv6.
            ParsePeersIPv4(response, responseLength, peers);
        }

        internal static void ParsePeersIPv4(byte[] response, int responseLength, List<IPEndPoint> peers)
        {
            if ((response == null) || (peers == null))
                return;

            byte[] ipBuffer = new byte[4];
            byte[] portBuffer = new byte[2];
            int n = 0;

            while (responseLength > (25 + 6 * n))
            {
                Buffer.BlockCopy(response, 20 + 6 * n, ipBuffer, 0, 4);
                Buffer.BlockCopy(response, 24 + 6 * n, portBuffer, 0, 2);
                Array.Reverse(portBuffer);

                AddPeer(new IPAddress(ipBuffer), BitConverter.ToUInt16(portBuffer, 0), peers);
                n++;
            }
        }

        internal static void ParsePeersIPv6(byte[] response, int responseLength, List<IPEndPoint> peers)
        {
            if ((response == null) || (peers == null))
                return;

            byte[] ipBuffer = new byte[16];
            byte[] portBuffer = new byte[2];
            int n = 0;

            while (responseLength > (37 + 18 * n))
            {
                Buffer.BlockCopy(response, 20 + 18 * n, ipBuffer, 0, 16);
                Buffer.BlockCopy(response, 36 + 18 * n, portBuffer, 0, 2);
                Array.Reverse(portBuffer);

                AddPeer(new IPAddress(ipBuffer), BitConverter.ToUInt16(portBuffer, 0), peers);
                n++;
            }
        }

        static void AddPeer(IPAddress address, int port, List<IPEndPoint> peers)
        {
            if ((peers.Count >= MaxPeers) || IsDiscardedPeer(address, port))
                return;

            peers.Add(new IPEndPoint(address, port));
        }

        #endregion

        #region protected

        protected override async Task UpdateTrackerAsync(TrackerClientEvent @event, IPEndPoint clientEP)
        {
            SocksProxyUdpAssociateHandler proxyHandler = null;
            Socket udpSocket = null;
            EndPoint trackerEP;
            if (IPAddress.TryParse(_trackerURI.Host, out IPAddress trackerAddress))
                trackerEP = new IPEndPoint(trackerAddress, _trackerURI.Port);
            else
                trackerEP = new DomainEndPoint(_trackerURI.Host, _trackerURI.Port);

            if (_proxy == null)
            {
                trackerEP = await ResolveTrackerEndPointAsync(_trackerURI.DnsSafeHost, _trackerURI.Port);

                udpSocket = CreateTrackerSocket(trackerEP.AddressFamily);
            }
            else
            {
                //names are resolved remotely by the proxy, so the resolved-address filter cannot run: reject internal host names and private literals here
                await EnsureTrackerHostAllowedAsync(_trackerURI.DnsSafeHost, resolveHostnames: false);

                switch (_proxy.Type)
                {
                    case NetProxyType.Socks5:
                        proxyHandler = await (_proxy as SocksProxy).UdpAssociateAsync();
                        break;

                    default:
                        throw new NotSupportedException("Proxy type is not supported by Udp tracker.");
                }
            }

            try
            {
                for (int n = 0; n < 2; n++)
                {
                    if ((_connectionId == null) || (_connectionIdExpires <= DateTime.UtcNow))
                    {
                        //GET CONNECTION ID
                        RandomNumberGenerator.Fill(_transactionID);
                        _connectionId = await GetConnectionIdAsync(udpSocket, proxyHandler, trackerEP, _transactionID);
                        _connectionIdExpires = DateTime.UtcNow.AddMinutes(1);
                    }

                    try
                    {
                        RandomNumberGenerator.Fill(_transactionID);
                        byte[] announceResponse = await GetAnnounceResponseAsync(udpSocket, proxyHandler, trackerEP, _transactionID, _connectionId, @event, clientEP);

                        byte[] buffer = new byte[4];

                        Buffer.BlockCopy(announceResponse, 8, buffer, 0, 4);
                        Array.Reverse(buffer);
                        _interval = ClampInterval(BitConverter.ToInt32(buffer, 0));

                        Buffer.BlockCopy(announceResponse, 12, buffer, 0, 4);
                        Array.Reverse(buffer);
                        _leachers = ClampTrackerCount(BitConverter.ToInt32(buffer, 0));

                        Buffer.BlockCopy(announceResponse, 16, buffer, 0, 4);
                        Array.Reverse(buffer);
                        _seeders = ClampTrackerCount(BitConverter.ToInt32(buffer, 0));

                        _peers.Clear();

                        ParseAnnouncePeers(announceResponse, announceResponse.Length, _peers);

                        return;
                    }
                    catch (SocketException ex)
                    {
                        if (ex.ErrorCode != (int)SocketError.TimedOut)
                            throw new TrackerClientException(ex.Message, ex);

                        _connectionId = null;
                    }
                }

                throw new TrackerClientException("No response from tracker.");
            }
            finally
            {
                if (proxyHandler != null)
                    proxyHandler.Dispose();

                if (udpSocket != null)
                    udpSocket.Close();
            }
        }

        #endregion
    }
}
