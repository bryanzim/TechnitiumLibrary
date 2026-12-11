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
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public class HttpProxy : NetProxy
    {
        #region variables

        private static readonly char[] spaceSeparator = new char[] { ' ' };

        internal const int DefaultConnectHeaderTimeoutMilliseconds = 30000;

        #endregion

        #region constructors

        public HttpProxy(EndPoint proxyEP, NetworkCredential? credential = null)
            : base(NetProxyType.Http, proxyEP, credential)
        { }

        #endregion

        #region public

        public override Uri GetProxy(Uri destination)
        {
            if (_viaProxy != null)
                return base.GetProxy(destination);

            if (IsBypassed(destination))
                return destination;

            return new Uri("http://" + _proxyEP.ToString());
        }

        #endregion

        #region protected

        protected override async Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken)
        {
            try
            {
                await viaSocket.SendAsync(Encoding.ASCII.GetBytes(BuildConnectRequest(remoteEP, _credential)), SocketFlags.None, cancellationToken);

                // Async reads must not wait forever when the proxy never finishes headers.
                using (CancellationTokenSource headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    int receiveTimeout = viaSocket.ReceiveTimeout;
                    headerTimeout.CancelAfter(receiveTimeout > 0 ? receiveTimeout : DefaultConnectHeaderTimeoutMilliseconds);

                    string httpResponse = await ReadConnectHeaderAsync(viaSocket, headerTimeout.Token);
                    string[] httpResponseParts = httpResponse.Split('\r')[0].Split(spaceSeparator, 3);

                    if (httpResponseParts.Length != 3)
                        throw new HttpProxyException("Invalid response received from remote server: " + httpResponse);

                    switch (httpResponseParts[1])
                    {
                        case "200":
                            return viaSocket;

                        case "407":
                            throw new HttpProxyAuthenticationFailedException("The remote server returned an error: (" + httpResponseParts[1] + ") Proxy Authorization Required");

                        default:
                            throw new HttpProxyException("The remote server returned an error: (" + httpResponseParts[1] + ") " + httpResponseParts[2]);
                    }
                }
            }
            catch
            {
                viaSocket.Dispose();
                throw;
            }
        }

        internal const int MaxConnectHeaderLength = 4096;

        // RFC 9110 requires Host on CONNECT; authority matches the request-target.
        internal static string BuildConnectRequest(EndPoint remoteEP, NetworkCredential? credential)
        {
            string authority = remoteEP.ToString();
            string httpConnectRequest = "CONNECT " + authority + " HTTP/1.0\r\nHost: " + authority + "\r\n";

            if (credential != null)
            {
                // Fail closed on non-ASCII credentials; lossy ASCII would map them to '?' and alias logins.
                Encoding ascii = Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
                httpConnectRequest += "Proxy-Authorization: Basic " + Convert.ToBase64String(ascii.GetBytes(credential.UserName + ":" + credential.Password)) + "\r\n";
            }

            return httpConnectRequest + "\r\n";
        }

        // Reads one byte at a time so nothing past the blank line (tunnelled payload) is consumed.
        internal static async Task<string> ReadConnectHeaderAsync(Socket viaSocket, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[MaxConnectHeaderLength];
            byte[] one = new byte[1];
            int length = 0;

            while (true)
            {
                int bytesRecv = await viaSocket.ReceiveAsync(one, SocketFlags.None, cancellationToken);
                if (bytesRecv < 1)
                    throw new HttpProxyException("No response was received from http proxy server.");

                buffer[length++] = one[0];

                if ((length >= 4) && (buffer[length - 4] == (byte)'\r') && (buffer[length - 3] == (byte)'\n') && (buffer[length - 2] == (byte)'\r') && (buffer[length - 1] == (byte)'\n'))
                    return Encoding.ASCII.GetString(buffer, 0, length);

                if (length >= buffer.Length)
                    throw new HttpProxyException("HTTP proxy response header is too large.");
            }
        }

        #endregion
    }
}
