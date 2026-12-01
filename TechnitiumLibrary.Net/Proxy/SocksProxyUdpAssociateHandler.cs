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
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;

namespace TechnitiumLibrary.Net.Proxy
{
    public class SocksProxyUdpAssociateHandler : IProxyServerUdpAssociateHandler, IDisposable
    {
        #region variables

        readonly Socket _controlSocket;
        readonly Socket _udpSocket;
        EndPoint _relayEP;
        bool _acceptAnyRelayPort;
        EndPoint _lastRemoteEndPoint;

        #endregion

        #region constructor

        internal SocksProxyUdpAssociateHandler(Socket controlSocket, Socket udpSocket, EndPoint relayEP)
        {
            _controlSocket = controlSocket;
            _udpSocket = udpSocket;
            _relayEP = relayEP;
            _acceptAnyRelayPort = relayEP.GetPort() == 0;

            _ = ReadControlSocketAsync();
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        bool _disposed = false;
        readonly object _disposeLock = new object();

        protected virtual void Dispose(bool disposing)
        {
            lock (_disposeLock)
            {
                if (_disposed)
                    return;

                if (disposing)
                {
                    if (_controlSocket != null)
                    {
                        try
                        {
                            if (_controlSocket.Connected)
                                _controlSocket.Shutdown(SocketShutdown.Both);
                        }
                        catch
                        { }

                        _controlSocket.Dispose();
                    }

                    if (_udpSocket != null)
                        _udpSocket.Dispose();
                }

                _disposed = true;
            }
        }

        #endregion

        #region private

        private async Task ReadControlSocketAsync()
        {
            try
            {
                byte[] buffer = new byte[128];
                int bytesRecv;

                while (true)
                {
                    bytesRecv = await _controlSocket.ReceiveAsync(buffer, SocketFlags.None);
                    if (bytesRecv < 1)
                        break;
                }
            }
            finally
            {
                Dispose();
            }
        }

        #endregion

        #region public

        public async Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            if ((_relayEP == null) || _acceptAnyRelayPort)
                return 0; //relay ep not known yet

            EndPoint relayEP = await EndPointExtensions.ResolveUdpSendEndPointAsync(_relayEP, _udpSocket.AddressFamily, cancellationToken);
            if (!ReferenceEquals(relayEP, _relayEP))
                _relayEP = relayEP;

            //get type, address bytes & port bytes
            SocksAddressType type;
            byte[] address;
            ushort port;

            switch (remoteEP.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    {
                        type = SocksAddressType.IPv4Address;

                        IPEndPoint ep = (remoteEP as IPEndPoint)!;
                        address = ep.Address.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                case AddressFamily.InterNetworkV6:
                    {
                        type = SocksAddressType.IPv6Address;

                        IPEndPoint ep = (remoteEP as IPEndPoint)!;
                        address = ep.Address.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                case AddressFamily.Unspecified:
                    {
                        type = SocksAddressType.DomainName;

                        DomainEndPoint ep = (remoteEP as DomainEndPoint)!;
                        address = ep.GetAddressBytes();
                        port = Convert.ToUInt16(ep.Port);
                    }
                    break;

                default:
                    throw new NotSupportedException("Address Family not supported.");
            }

            //create datagram
            int datagramLength = address.Length + 6 + buffer.Count;
            byte[] datagram = ArrayPool<byte>.Shared.Rent(datagramLength);

            try
            {
                datagram[0] = 0x00;
                datagram[1] = 0x00;
                datagram[2] = 0x00;
                datagram[3] = (byte)type;

                Buffer.BlockCopy(address, 0, datagram, 4, address.Length);

                datagram[4 + address.Length] = (byte)(port >> 8);
                datagram[4 + address.Length + 1] = (byte)port;

                buffer.CopyTo(datagram, 4 + address.Length + 2);

                //send datagram
                return await _udpSocket.SendToAsync(new ArraySegment<byte>(datagram, 0, datagramLength), SocketFlags.None, relayEP, cancellationToken);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(datagram, clearArray: true);
            }
        }

        // Largest SOCKS5 UDP request header: RSV(2) + FRAG(1) + ATYP(1) + length(1) + 255 byte domain + port(2).
        internal const int MaxUdpHeaderLength = 262;

        public async Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default)
        {
            // A fresh array per datagram churns the large object heap for big buffers; borrow one for the call and clear it so relayed data does not linger in the pool.
            int datagramLength = MaxUdpHeaderLength + buffer.Count;
            byte[] datagram = ArrayPool<byte>.Shared.Rent(datagramLength);

            try
            {
                return await ReceiveFromAsync(datagram, datagramLength, buffer, cancellationToken);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(datagram, clearArray: true);
            }
        }

        private async Task<SocketReceiveFromResult> ReceiveFromAsync(byte[] datagram, int datagramLength, ArraySegment<byte> buffer, CancellationToken cancellationToken)
        {
            while (true)
            {
            SocketReceiveFromResult result = await _udpSocket.ReceiveFromAsync(new ArraySegment<byte>(datagram, 0, datagramLength), SocketFlags.None, SocketExtensions.GetEndPointAnyFor(_udpSocket.AddressFamily), cancellationToken);

            if (!IsFromRelay(result.RemoteEndPoint))
            {
                if (_acceptAnyRelayPort && (_relayEP is IPEndPoint expectedRelay) && (expectedRelay.Address.Equals(IPAddress.Any) || expectedRelay.Address.Equals(IPAddress.IPv6Any)))
                    throw new SocksProxyException("SOCKS UDP relay endpoint is not known.");

                continue;
            }

            try
            {
                if ((result.ReceivedBytes < 4) || (datagram[2] != 0))
                    continue; //incomplete, or FRAG must be 0; fragmented datagrams are not reassembled

                int headerLength;

                switch ((SocksAddressType)datagram[3])
                {
                    case SocksAddressType.IPv4Address:
                        headerLength = 10;
                        break;

                    case SocksAddressType.IPv6Address:
                        headerLength = 22;
                        break;

                    case SocksAddressType.DomainName:
                        if (result.ReceivedBytes < 5)
                            continue;

                        headerLength = 7 + datagram[4];
                        break;

                    default:
                        continue;
                }

                if (result.ReceivedBytes < headerLength)
                    continue;

                EndPoint remoteEP;

                switch ((SocksAddressType)datagram[3])
                {
                    case SocksAddressType.IPv4Address:
                        {
                            byte[] address = new byte[4];
                            Buffer.BlockCopy(datagram, 3 + 1, address, 0, 4);

                            byte[] port = new byte[2];
                            Buffer.BlockCopy(datagram, 3 + 1 + 4, port, 0, 2);
                            Array.Reverse(port);

                            remoteEP = new IPEndPoint(new IPAddress(address), BitConverter.ToUInt16(port, 0));
                        }
                        break;

                    case SocksAddressType.IPv6Address:
                        {
                            byte[] address = new byte[16];
                            Buffer.BlockCopy(datagram, 3 + 1, address, 0, 16);

                            byte[] port = new byte[2];
                            Buffer.BlockCopy(datagram, 3 + 1 + 16, port, 0, 2);
                            Array.Reverse(port);

                            remoteEP = new IPEndPoint(new IPAddress(address), BitConverter.ToUInt16(port, 0));
                        }
                        break;

                    case SocksAddressType.DomainName:
                        {
                            int length = datagram[3 + 1];

                            byte[] address = new byte[length];
                            Buffer.BlockCopy(datagram, 3 + 1 + 1, address, 0, length);

                            byte[] port = new byte[2];
                            Buffer.BlockCopy(datagram, 3 + 1 + 1 + length, port, 0, 2);
                            Array.Reverse(port);

                            string domain;
                            try
                            {
                                // Match SOCKS TCP endpoint parsing: reject empty/non-ASCII domain bytes (RFC 1928).
                                domain = SocksProxyServer.DecodeAsciiDomainName(address);
                            }
                            catch (SocksProxyException)
                            {
                                continue;
                            }

                            ushort domainPort = BitConverter.ToUInt16(port, 0);
                            if (IPAddress.TryParse(domain, out IPAddress ipAddress))
                                remoteEP = new IPEndPoint(ipAddress, domainPort);
                            else
                                remoteEP = new DomainEndPoint(domain, domainPort);
                        }
                        break;

                    default:
                        continue;
                }

                int dataOffset = headerLength;
                int dataSize = result.ReceivedBytes - dataOffset;

                if (dataSize < 0)
                    continue;

                if (dataSize > buffer.Count)
                    dataSize = buffer.Count;

                ArraySegment<byte> recvData = new ArraySegment<byte>(datagram, dataOffset, dataSize);
                recvData.CopyTo(buffer);

                if (_acceptAnyRelayPort)
                {
                    _relayEP = result.RemoteEndPoint;
                    _acceptAnyRelayPort = false;
                }

                _lastRemoteEndPoint = remoteEP;

                return new SocketReceiveFromResult() { ReceivedBytes = dataSize, RemoteEndPoint = remoteEP };
            }
            catch (Exception ex) when (SocksProxyServer.IsMalformedUdpDatagram(ex))
            {
                continue;
            }
            }
        }

        internal static bool IsAcceptableUdpReplySource(EndPoint expected, EndPoint actual)
        {
            if ((expected is null) || (actual is null))
                return false;

            if (expected.Equals(actual))
                return true;

            // Domain destinations are matched by the caller through TryPinDomainReplySource; port-only matching is unsafe.
            return false;
        }

        // A domain destination's reply carries an IP source, so it can never equal the DomainEndPoint.
        // Pin the first reply source (port must match) and require every later reply to come from that same IP:port.
        internal static bool TryPinDomainReplySource(ref IPEndPoint? pinned, EndPoint expected, EndPoint actual)
        {
            if ((expected is null) || (actual is null))
                return false;

            if (expected is not DomainEndPoint domain)
                return IsAcceptableUdpReplySource(expected, actual);

            if (actual is not IPEndPoint actualIp)
                return false;

            if ((domain.Port != 0) && (domain.Port != actualIp.Port))
                return false;

            IPAddress actualAddress = actualIp.Address.IsIPv4MappedToIPv6 ? actualIp.Address.MapToIPv4() : actualIp.Address;

            if (pinned is null)
            {
                pinned = new IPEndPoint(actualAddress, actualIp.Port);
                return true;
            }

            return (pinned.Port == actualIp.Port) && pinned.Address.Equals(actualAddress);
        }

        bool IsFromRelay(EndPoint remoteEP)
        {
            if (_relayEP is null)
                return false;

            if (_acceptAnyRelayPort)
            {
                if (_relayEP is IPEndPoint expectedIp)
                {
                    if (expectedIp.Address.Equals(IPAddress.Any) || expectedIp.Address.Equals(IPAddress.IPv6Any))
                        return false;

                    return (remoteEP is IPEndPoint actualIp) && expectedIp.Address.Equals(actualIp.Address);
                }

                if ((_relayEP is DomainEndPoint expectedDomain) && (remoteEP is DomainEndPoint actualDomain))
                    return DnsDatagram.EqualsIgnoreCaseAscii(expectedDomain.Address, actualDomain.Address);

                return false;
            }

            return _relayEP.Equals(remoteEP);
        }

        public async Task<int> UdpQueryAsync(ArraySegment<byte> request, ArraySegment<byte> response, EndPoint remoteEP, int timeout = 10000, int retries = 1, bool expBackoffTimeout = false, Func<int, bool>? isResponseValid = null, CancellationToken cancellationToken = default)
        {
            IPEndPoint? pinnedReplySource = null;

            async Task<int> ReceiveFromAsync(CancellationToken cancellationToken)
            {
                while (true)
                {
                    SocketReceiveFromResult result = await this.ReceiveFromAsync(response, cancellationToken);

                    // Domain destinations reply from an IP: the first matching reply source is pinned for the rest of the query.
                    // A reply is only pinned once it also passes validation, so a forged datagram cannot claim the pin.
                    IPEndPoint? candidatePin = pinnedReplySource;
                    if (TryPinDomainReplySource(ref candidatePin, remoteEP, result.RemoteEndPoint) && ((isResponseValid is null) || isResponseValid(result.ReceivedBytes)))
                    {
                        pinnedReplySource = candidatePin;
                        return result.ReceivedBytes; //got valid response
                    }
                }
            }

            using CancellationTokenSource cancellationTokenSource = new CancellationTokenSource();
            await using CancellationTokenRegistration ctr = cancellationToken.Register(cancellationTokenSource.Cancel);

            Task<int>? recvTask = null;

            try
            {
                int timeoutValue = timeout;
                int retry = 0;
                while (retry < retries) //retry loop
                {
                    if (expBackoffTimeout)
                        timeoutValue = timeout * (1 << retry);

                    retry++;

                    //send request
                    await SendToAsync(request, remoteEP, cancellationToken);

                    //receive with timeout
                    if (recvTask is null)
                        recvTask = ReceiveFromAsync(cancellationTokenSource.Token);

                    if ((await Task.WhenAny(recvTask, Task.Delay(timeoutValue, cancellationTokenSource.Token)) == recvTask) || (recvTask.Status == TaskStatus.RanToCompletion))
                        return await recvTask;

                    //recv timed out
                }

                throw new SocketException((int)SocketError.TimedOut);
            }
            finally
            {
                cancellationTokenSource.Cancel(); //to stop delay task and recv task

                //the receive may still be writing into the caller's response buffer: wait for it to finish before returning
                await SocketExtensions.WaitForReceiveToFinishAsync(recvTask);
            }
        }

        #endregion

        #region properties

        public bool ProxyConnected
        { get { return _controlSocket.Connected; } }

        public EndPoint? ProxyUdpRelayEndPoint
        { get { return _relayEP; } }

        public EndPoint LastRemoteEndPoint
        { get { return _lastRemoteEndPoint; } }

        #endregion
    }
}
