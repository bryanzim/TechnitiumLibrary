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

using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns.ClientConnection
{
    public class TlsClientConnection : TcpClientConnection
    {
        #region variables

        const int TLS_WAIT_TIMEOUT = 10000;

        #endregion

        #region constructor

        public TlsClientConnection(NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
            : base(DnsTransportProtocol.Tls, server, proxy, allowPrivateNameServers)
        { }

        #endregion

        #region protected

        protected override async Task<Stream> GetNetworkStreamAsync(Socket socket, CancellationToken cancellationToken)
        {
            SslStream tlsStream = new SslStream(new NetworkStream(socket, true));

            try
            {
                await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                {
                    return tlsStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions() { TargetHost = _server.Host }, cancellationToken1);
                }, TLS_WAIT_TIMEOUT, cancellationToken);
            }
            catch
            {
                //a failed handshake must not leave the connected socket open
                await tlsStream.DisposeAsync();
                throw;
            }

            return tlsStream;
        }

        #endregion
    }
}
