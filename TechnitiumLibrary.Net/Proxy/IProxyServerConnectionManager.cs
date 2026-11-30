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
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public interface IProxyServerConnectionManager
    {
        // When false, the proxy server must not resolve DomainEndPoint with local DNS; pass the name through to the manager (e.g. Tor/SOCKS).
        bool ResolvesDestinationsLocally
        { get { return true; } }

        Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default);

        Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family);

        // preferLocalAddress is the SOCKS control-socket address; a manager that can bind locally uses it to avoid opening the BIND listener on every interface.
        // Managers that cannot honour it (pinned to an interface, or binding on a remote proxy) ignore it, which is what this default does.
        Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family, IPAddress? preferLocalAddress)
        {
            return GetBindHandlerAsync(family);
        }

        Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP);
    }

    public interface IProxyServerExtendedConnectionManager : IProxyServerConnectionManager
    {
        Task<Socket> ConnectAsync(EndPoint remoteEP, string? username, CancellationToken cancellationToken = default);
    }

    public interface IProxyServerBindHandler : IDisposable
    {
        Task<Socket> AcceptAsync(CancellationToken cancellationToken = default);

        void SetExpectedRemoteEndPoint(EndPoint expectedRemoteEndPoint);

        SocksProxyReplyCode ReplyCode { get; }

        EndPoint? ProxyRemoteEndPoint { get; }

        EndPoint ProxyLocalEndPoint { get; }
    }

    public interface IProxyServerUdpAssociateHandler : IDisposable
    {
        // True when this handler resolves DomainEndPoint locally before sending (e.g. mixed load-balancer filter wrapper).
        // Callers that record UDP allow-lists should resolve names too so replies are matched by IP instead of a weak port-only pin.
        bool ResolvesDomainDestinationsLocally
        { get { return false; } }

        Task<int> SendToAsync(ArraySegment<byte> buffer, EndPoint remoteEP, CancellationToken cancellationToken = default);

        Task<SocketReceiveFromResult> ReceiveFromAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken = default);
    }
}
