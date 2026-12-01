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
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Quic;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns.ClientConnection
{
#pragma warning disable CA1416 // Validate platform compatibility
    public class HttpsClientConnection : DnsClientConnection
    {
        #region variables

        internal const int MaxDnsMessageLength = 65535;

        readonly HttpClient _httpClient;
        UdpTunnelProxy? _udpTunnelProxy;
        readonly SemaphoreSlim _udpTunnelSemaphore = new SemaphoreSlim(1, 1);

        #endregion

        #region constructor

        public HttpsClientConnection(NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
            : base(server, proxy, allowPrivateNameServers)
        {
            if (server.Protocol != DnsTransportProtocol.Https)
                throw new ArgumentException("Name server protocol does not match.", nameof(server));

            ValidateDohScheme(server);

            SocketsHttpHandler handler = new SocketsHttpHandler();
            handler.EnableMultipleHttp2Connections = true;
            handler.UseProxy = false;
            handler.AllowAutoRedirect = false; //DoH must not follow redirects to an untrusted Location

            if (DnsDatagram.EqualsIgnoreCaseAscii(_server.DoHEndPoint.Scheme, "h3"))
            {
                handler.SslOptions.TargetHost = Http3SslTargetHost(_server.DoHEndPoint);
            }
            else
            {
                if (_proxy is null)
                    handler.ConnectCallback += ConnectCallback;
                else
                    handler.ConnectCallback += ProxyConnectCallback;
            }

            _httpClient = new HttpClient(handler);
            _httpClient.MaxResponseContentBufferSize = MaxDnsMessageLength;
            _httpClient.DefaultRequestHeaders.Add("accept", "application/dns-message");
            _httpClient.DefaultRequestHeaders.Add("user-agent", "DoH client");
        }

        // Defence in depth: refuse to send DNS queries in cleartext unless the address was explicitly opted in.
        internal static void ValidateDohScheme(NameServerAddress server)
        {
            Uri? dohEndPoint = server.DoHEndPoint;
            if (dohEndPoint is null)
                throw new ArgumentException("Name server does not have a DoH endpoint.", nameof(server));

            NameServerAddress.ValidateDohScheme(dohEndPoint, server.AllowInsecureHttp);
        }

        internal static string Http3SslTargetHost(Uri dohEndPoint)
        {
            string host = dohEndPoint.Host;

            // h3 is not a known Uri scheme, so an IPv6 host keeps its brackets.
            if ((host.Length > 2) && (host[0] == '[') && (host[host.Length - 1] == ']'))
                return host.Substring(1, host.Length - 2);

            return host;
        }

        #endregion

        #region IDisposable

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Pooled)
            {
                _httpClient?.Dispose();
                _udpTunnelProxy?.Dispose();
            }
        }

        protected override ValueTask DisposeAsyncCore()
        {
            if (!Pooled)
            {
                _httpClient?.Dispose();
                _udpTunnelProxy?.Dispose();
            }

            return ValueTask.CompletedTask;
        }

        #endregion

        #region private

        private async ValueTask<Stream> ConnectCallback(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
        {
            IPEndPoint remoteEP;

            if (DnsDatagram.EqualsIgnoreCaseAscii(_server.DoHEndPoint.Host, context.DnsEndPoint.Host))
            {
                if (_server.IsIPEndPointStale)
                    await _server.RecursiveResolveIPAddressAsync(cancellationToken: cancellationToken, allowPrivateNameServers: _allowPrivateNameServers);

                if (_server.IPEndPoint!.Port == context.DnsEndPoint.Port)
                    remoteEP = _server.IPEndPoint;
                else
                    remoteEP = new IPEndPoint(_server.IPEndPoint.Address, context.DnsEndPoint.Port);
            }
            else
            {
                remoteEP = await EndPointExtensions.GetEndPoint(context.DnsEndPoint.Host, context.DnsEndPoint.Port).GetIPEndPointAsync(_server.IPEndPoint is null ? AddressFamily.InterNetwork : _server.IPEndPoint.AddressFamily, true, cancellationToken);
            }

            Socket socket = new Socket(remoteEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

            try
            {
                switch (remoteEP.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        Tuple<IPEndPoint, byte[]?>? ipv4SourceEP = IPAddress.IsLoopback(remoteEP.Address) ? null : GetIPv4SourceEP();
                        if (ipv4SourceEP is not null)
                        {
                            if (ipv4SourceEP.Item2 is not null)
                                socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, ipv4SourceEP.Item2);

                            //Inform the kernel to not reserve an ephemeral port when using bind(2) with a port number of 0.  The port will later be automatically chosen at connect(2) time, in a way that allows sharing a source port as long as the 4-tuple is unique.
                            if (OperatingSystem.IsLinux())
                                socket.SetRawSocketOption(IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, [1, 0, 0, 0]);

                            socket.Bind(ipv4SourceEP.Item1);
                        }

                        break;

                    case AddressFamily.InterNetworkV6:
                        Tuple<IPEndPoint, byte[]?>? ipv6SourceEP = IPAddress.IsLoopback(remoteEP.Address) ? null : GetIPv6SourceEP();
                        if (ipv6SourceEP is not null)
                        {
                            if (ipv6SourceEP.Item2 is not null)
                                socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, ipv6SourceEP.Item2);

                            //Inform the kernel to not reserve an ephemeral port when using bind(2) with a port number of 0.  The port will later be automatically chosen at connect(2) time, in a way that allows sharing a source port as long as the 4-tuple is unique.
                            if (OperatingSystem.IsLinux())
                                socket.SetRawSocketOption(IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, [1, 0, 0, 0]);

                            socket.Bind(ipv6SourceEP.Item1);
                        }

                        break;
                }

                await TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                {
                    await socket.ConnectAsync(remoteEP, cancellationToken1);
                }, 30000, cancellationToken);

                socket.NoDelay = true;

                try
                {
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                    socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 10);
                    socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 2);
                    socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3); //IPPROTO_TCP.TCP_KEEPCNT - supported with Windows 10, version 1703 and above
                }
                catch
                { }

                return new NetworkStream(socket, true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        private async ValueTask<Stream> ProxyConnectCallback(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
        {
            EndPoint remoteEP;

            if (!_server.IsIPEndPointStale && DnsDatagram.EqualsIgnoreCaseAscii(_server.DoHEndPoint.Host, context.DnsEndPoint.Host))
            {
                if (_server.IPEndPoint!.Port == context.DnsEndPoint.Port)
                    remoteEP = _server.IPEndPoint;
                else
                    remoteEP = new IPEndPoint(_server.IPEndPoint.Address, context.DnsEndPoint.Port);
            }
            else
            {
                remoteEP = EndPointExtensions.GetEndPoint(context.DnsEndPoint.Host, context.DnsEndPoint.Port);
            }

            Socket socket = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
            {
                return _proxy!.ConnectAsync(remoteEP, cancellationToken1);
            }, 30000, cancellationToken);

            return new NetworkStream(socket, true);
        }

        // Concurrent queries on a pooled h3 connection must share one UDP tunnel: without serialization each caller sees it missing/broken, creates its own and orphans the others.
        internal async Task<UdpTunnelProxy> GetUdpTunnelProxyAsync(Func<CancellationToken, Task<UdpTunnelProxy>> createTunnelProxyAsync, CancellationToken cancellationToken)
        {
            UdpTunnelProxy? udpTunnelProxy = Volatile.Read(ref _udpTunnelProxy);
            if ((udpTunnelProxy is not null) && !udpTunnelProxy.IsBroken)
                return udpTunnelProxy;

            await _udpTunnelSemaphore.WaitAsync(cancellationToken);
            try
            {
                udpTunnelProxy = _udpTunnelProxy;
                if ((udpTunnelProxy is not null) && !udpTunnelProxy.IsBroken)
                    return udpTunnelProxy;

                udpTunnelProxy = await createTunnelProxyAsync(cancellationToken);
                Volatile.Write(ref _udpTunnelProxy, udpTunnelProxy);

                return udpTunnelProxy;
            }
            finally
            {
                _udpTunnelSemaphore.Release();
            }
        }

        private async Task<HttpRequestMessage> GetHttpRequestAsync(byte[] requestBuffer, CancellationToken cancellationToken)
        {
            bool isH3 = DnsDatagram.EqualsIgnoreCaseAscii(_server.DoHEndPoint.Scheme, "h3");
            Uri queryUri;
            Version httpVersion;
            HttpVersionPolicy httpVersionPolicy;

            if (_proxy is null)
            {
                if (isH3)
                {
                    if (_server.IsIPEndPointStale)
                        await _server.RecursiveResolveIPAddressAsync(cancellationToken: cancellationToken, allowPrivateNameServers: _allowPrivateNameServers);

                    IPEndPoint serverEP = _server.IPEndPoint!;

                    UdpTunnelProxy udpTunnelProxy = await GetUdpTunnelProxyAsync(delegate (CancellationToken cancellationToken1)
                    {
                        IPEndPoint bindEP;

                        if (serverEP.AddressFamily == AddressFamily.InterNetworkV6)
                            bindEP = new IPEndPoint(IPAddress.IPv6Any, 0);
                        else
                            bindEP = new IPEndPoint(IPAddress.Any, 0);

                        Socket remoteSocket = new Socket(bindEP.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

                        try
                        {
                            remoteSocket.Bind(bindEP);
                        }
                        catch
                        {
                            remoteSocket.Dispose();
                            throw;
                        }

                        return Task.FromResult(new UdpTunnelProxy(remoteSocket, serverEP));
                    }, cancellationToken);

                    queryUri = new Uri("https://" + udpTunnelProxy.TunnelEndPoint + _server.DoHEndPoint.PathAndQuery);
                    httpVersion = HttpVersion.Version30;
                    httpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
                }
                else
                {
                    queryUri = _server.DoHEndPoint;
                    httpVersion = HttpVersion.Version20;
                    httpVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                }
            }
            else
            {
                if (isH3)
                {
                    if (!await _proxy.IsUdpAvailableAsync(cancellationToken))
                        throw new DnsClientException("Unable to connect: The configured proxy server does not support UDP transport required by HTTP/3 protocol.");

                    NetProxy proxy = _proxy;

                    UdpTunnelProxy udpTunnelProxy = await GetUdpTunnelProxyAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return proxy.CreateUdpTunnelProxyAsync(_server.EndPoint, cancellationToken1);
                    }, cancellationToken);

                    queryUri = new Uri("https://" + udpTunnelProxy.TunnelEndPoint + _server.DoHEndPoint.PathAndQuery);
                    httpVersion = HttpVersion.Version30;
                    httpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
                }
                else
                {
                    queryUri = _server.DoHEndPoint;
                    httpVersion = HttpVersion.Version20;
                    httpVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                }
            }

            HttpRequestMessage httpRequest = new HttpRequestMessage(HttpMethod.Post, queryUri);

            httpRequest.Version = httpVersion;
            httpRequest.VersionPolicy = httpVersionPolicy;

            if (isH3)
                httpRequest.Headers.Host = _server.DoHEndPoint.Authority; //override host header since URI now has udp tunnel end point

            httpRequest.Content = new ByteArrayContent(requestBuffer);
            httpRequest.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");

            return httpRequest;
        }

        //RFC 8484 §4.2.1 / §5.1: a DoH body is a DNS message only when Content-Type is application/dns-message. Parameters are allowed.
        internal static bool IsDnsMessageContentType(MediaTypeHeaderValue? contentType)
        {
            if ((contentType is null) || string.IsNullOrEmpty(contentType.MediaType))
                return false;

            string mediaType = contentType.MediaType.Trim();
            int semicolon = mediaType.IndexOf(';');
            if (semicolon >= 0)
                mediaType = mediaType.Substring(0, semicolon).Trim();

            return DnsDatagram.EqualsIgnoreCaseAscii(mediaType, "application/dns-message");
        }

        #endregion

        #region public

        public override Task<DnsDatagram> QueryAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken)
        {
            return TrackQueryAsync(delegate () { return QueryCoreAsync(request, timeout, retries, cancellationToken); });
        }

        private async Task<DnsDatagram> QueryCoreAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken)
        {
            //serialize request
            byte[] requestBuffer;

            using (MemoryStream mS = new MemoryStream(512))
            {
                request.WriteTo(mS);
                requestBuffer = mS.ToArray();
            }

            //DoH wire format request
            Stopwatch stopwatch = new Stopwatch();

            stopwatch.Start();

            bool resetRetryDone = false;
            int retry = 0;
            while (retry < retries) //retry loop
            {
                cancellationToken.ThrowIfCancellationRequested();

                retry++;

                Task<HttpResponseMessage> task;

                using (CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource())
                {
                    await using (CancellationTokenRegistration ctr = cancellationToken.Register(timeoutCancellationTokenSource.Cancel))
                    {
                        task = _httpClient.SendAsync(await GetHttpRequestAsync(requestBuffer, timeoutCancellationTokenSource.Token), timeoutCancellationTokenSource.Token);

                        if ((await Task.WhenAny(task, Task.Delay(timeout, timeoutCancellationTokenSource.Token)) != task) && (task.Status != TaskStatus.RanToCompletion))
                        {
                            timeoutCancellationTokenSource.Cancel(); //to stop running task
                            continue; //request timed out; retry
                        }

                        timeoutCancellationTokenSource.Cancel(); //to stop delay task
                    }
                }

                HttpResponseMessage httpResponse;

                try
                {
                    httpResponse = await task;
                }
                catch (HttpRequestException ex)
                {
                    if ((retry == 1) && (_udpTunnelProxy is not null))
                    {
                        if (ex.InnerException is SocketException ex1)
                        {
                            switch (ex1.SocketErrorCode)
                            {
                                case SocketError.HostUnreachable:
                                    if (!resetRetryDone)
                                    {
                                        //host unreachable on first attempt; retry to reconnect
                                        retry = 0;
                                        resetRetryDone = true;
                                    }
                                    else
                                    {
                                        //close existing connection to allow reconnection later
                                        _udpTunnelProxy.Dispose();
                                    }

                                    continue;
                            }
                        }
                        else if (ex.InnerException is QuicException ex2)
                        {
                            switch (ex2.QuicError)
                            {
                                case QuicError.ConnectionIdle:
                                    if (!resetRetryDone)
                                    {
                                        //close existing connection to allow reconnection later
                                        _udpTunnelProxy.Dispose();

                                        //connection idle on first attempt; retry to reconnect
                                        retry = 0;
                                        resetRetryDone = true;
                                        continue;
                                    }

                                    break;
                            }
                        }
                    }

                    throw;
                }

                httpResponse.EnsureSuccessStatusCode();

                //Any other media type is not a DNS response, even when the HTTP status is successful.
                if ((httpResponse.Content is null) || !IsDnsMessageContentType(httpResponse.Content.Headers.ContentType))
                {
                    httpResponse.Dispose();
                    continue;
                }

                stopwatch.Stop();

                byte[] responseBuffer = await httpResponse.Content.ReadAsByteArrayAsync(cancellationToken);

                //parse response
                using (MemoryStream mS = new MemoryStream(responseBuffer, false))
                {
                    DnsDatagram response = DnsDatagram.ReadFrom(mS);

                    response.SetMetadata(_server, stopwatch.Elapsed.TotalMilliseconds);

                    ValidateResponse(request, response);

                    return response;
                }
            }

            throw new DnsClientNoResponseException("DnsClient failed to resolve the request" + (request.Question.Count > 0 ? " '" + request.Question[0].ToString() + "'" : "") + ": request timed out for name server [" + _server.ToString() + "].");
        }

        #endregion

        #region properties

        #endregion
    }

#pragma warning restore CA1416 // Validate platform compatibility
}
