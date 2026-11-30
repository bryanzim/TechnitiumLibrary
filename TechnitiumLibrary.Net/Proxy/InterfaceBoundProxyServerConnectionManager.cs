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
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    /// <summary>
    /// Connects, binds and sends UDP only through the network interface that owns the configured bind address.
    /// <para>
    /// DNS leak: only the sockets created by this manager are pinned to the interface. When a destination is a host name (a
    /// <see cref="DomainEndPoint"/> or an endpoint of unspecified address family) it is resolved before the socket is created, with the
    /// operating system resolver, which does not use the bound interface and may query a resolver outside the intended network path. Callers that
    /// must not leak lookups outside the interface must resolve the host name themselves over the bound interface and pass an
    /// <see cref="IPEndPoint"/> to <see cref="ConnectAsync(EndPoint, CancellationToken)"/>; an <see cref="IPEndPoint"/> destination is never resolved.
    /// </para>
    /// </summary>
    public class InterfaceBoundProxyServerConnectionManager : DefaultProxyServerConnectionManager
    {
        #region variables

        readonly IPEndPoint _bindEP;
        readonly byte[]? _bindToInterfaceName;

        #endregion

        #region constructor

        // On Unix the connections are pinned to the interface that owns bindAddress with SO_BINDTODEVICE and the constructor throws ArgumentException when no interface owns it.
        // On Windows there is no interface pinning: the socket is bound to bindAddress itself, so a bind address that no interface owns fails the bind, and therefore the connect, at connect time.
        public InterfaceBoundProxyServerConnectionManager(IPAddress bindAddress)
        {
            _bindEP = new IPEndPoint(bindAddress, 0);

            switch (Environment.OSVersion.Platform)
            {
                case PlatformID.Win32NT:
                    break;

                case PlatformID.Unix:
                    //find interface name; fail closed when no interface owns the bind address so the socket is never left unpinned from the intended interface
                    _bindToInterfaceName = ResolveBindToInterfaceName(bindAddress, EnumerateInterfaceAddresses());
                    break;

                default:
                    throw new PlatformNotSupportedException();
            }
        }

        #endregion

        #region private

        private static IEnumerable<KeyValuePair<string, IPAddress>> EnumerateInterfaceAddresses()
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (UnicastIPAddressInformation ip in nic.GetIPProperties().UnicastAddresses)
                    yield return new KeyValuePair<string, IPAddress>(nic.Name, ip.Address);
            }
        }

        // Returns the SO_BINDTODEVICE name of the interface that owns bindAddress. A wildcard address has no owning interface and stays unpinned.
        // Any other address that no interface owns is rejected instead of silently continuing without an interface binding.
        internal static byte[]? ResolveBindToInterfaceName(IPAddress bindAddress, IEnumerable<KeyValuePair<string, IPAddress>> interfaceAddresses)
        {
            ArgumentNullException.ThrowIfNull(bindAddress);

            if (bindAddress.Equals(IPAddress.Any) || bindAddress.Equals(IPAddress.IPv6Any))
                return null;

            foreach (KeyValuePair<string, IPAddress> interfaceAddress in interfaceAddresses)
            {
                if (interfaceAddress.Value.Equals(bindAddress))
                    return Encoding.Latin1.GetBytes(interfaceAddress.Key);
            }

            throw new ArgumentException("No network interface has the bind address " + bindAddress + ".", nameof(bindAddress));
        }

        #endregion

        #region public

        public override async Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
        {
            using CancellationTokenSource connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectTimeout.CancelAfter(ConnectTimeoutMilliseconds);

            if (remoteEP.AddressFamily == AddressFamily.Unspecified)
                remoteEP = await remoteEP.GetIPEndPointAsync(_bindEP.AddressFamily, cancellationToken: connectTimeout.Token);

            if (_bindEP.AddressFamily != remoteEP.AddressFamily)
                throw new SocketException((int)SocketError.NetworkUnreachable);

            Socket socket = new Socket(remoteEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            try
            {
                if (_bindToInterfaceName is not null)
                    socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, _bindToInterfaceName);

                socket.Bind(_bindEP);

                await socket.ConnectAsync(remoteEP, connectTimeout.Token);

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

        public override Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
        {
            if (_bindEP.AddressFamily != family)
                throw new SocketException((int)SocketError.NetworkUnreachable);

            IProxyServerBindHandler bindHandler = new BindHandler(_bindEP, _bindToInterfaceName);
            return Task.FromResult(bindHandler);
        }

        // SOCKS BIND prefers the control-socket address for DefaultProxyServerConnectionManager; keep InterfaceBound pinned.
        public override Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family, IPAddress preferLocalAddress)
        {
            return GetBindHandlerAsync(family);
        }

        public override Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
        {
            if (_bindEP.AddressFamily != localEP.AddressFamily)
                throw new SocketException((int)SocketError.NetworkUnreachable);

            IProxyServerUdpAssociateHandler udpHandler = new UdpSocketHandler(_bindEP, _bindToInterfaceName);
            return Task.FromResult(udpHandler);
        }

        #endregion

        #region properties

        public IPAddress BindAddress
        { get { return _bindEP.Address; } }

        #endregion
    }
}
