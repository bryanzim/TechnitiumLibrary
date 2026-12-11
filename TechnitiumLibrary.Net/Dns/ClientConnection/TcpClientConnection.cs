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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns.ClientConnection
{
    public class TcpClientConnection : DnsClientConnection
    {
        #region variables

        const int ASYNC_MINIMUM_RECEIVE_TIMEOUT = 120000;

        Socket? _socket;
        Stream? _tcpStream;

        readonly ConcurrentDictionary<ushort, Transaction> _transactions = new ConcurrentDictionary<ushort, Transaction>();

        readonly MemoryStream _sendBuffer = new MemoryStream(512);
        readonly MemoryStream _recvBuffer = new MemoryStream(4096);

        readonly SemaphoreSlim _sendRequestSemaphore = new SemaphoreSlim(1, 1);

        volatile int _maxQueryTimeout;

        #endregion

        #region constructor

        public TcpClientConnection(NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
            : base(server, proxy, allowPrivateNameServers)
        {
            if (server.Protocol != DnsTransportProtocol.Tcp)
                throw new ArgumentException("Name server protocol does not match.", nameof(server));
        }

        protected TcpClientConnection(DnsTransportProtocol protocol, NameServerAddress server, NetProxy? proxy, bool allowPrivateNameServers = false)
            : base(server, proxy, allowPrivateNameServers)
        {
            if (server.Protocol != protocol)
                throw new ArgumentException("Name server protocol does not match.", nameof(server));
        }

        #endregion

        #region IDisposable

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Pooled)
            {
                if (_socket is not null)
                {
                    try
                    {
                        if (_socket.Connected)
                            _socket.Shutdown(SocketShutdown.Both);
                    }
                    catch
                    { }

                    _socket.Dispose();
                }

                _tcpStream?.Dispose();

                _sendBuffer?.Dispose();

                _recvBuffer?.Dispose();

                _sendRequestSemaphore?.Dispose();
            }
        }

        protected override async ValueTask DisposeAsyncCore()
        {
            if (!Pooled)
            {
                if (_socket is not null)
                {
                    try
                    {
                        if (_socket.Connected)
                            _socket.Shutdown(SocketShutdown.Both);
                    }
                    catch
                    { }

                    _socket.Dispose();
                }

                if (_tcpStream is not null)
                    await _tcpStream.DisposeAsync();

                if (_sendBuffer is not null)
                    await _sendBuffer.DisposeAsync();

                if (_recvBuffer is not null)
                    await _recvBuffer.DisposeAsync();

                _sendRequestSemaphore?.Dispose();
            }
        }

        #endregion

        #region private

        private async Task<Stream> GetConnectionAsync(CancellationToken cancellationToken)
        {
            if (_tcpStream is not null)
            {
                if ((_socket is not null) && _socket.Connected)
                    return _tcpStream;

                _tcpStream.Dispose();
            }

            Socket? socket = null;

            try
            {
                if (_proxy is null)
                {
                    if (_server.IsIPEndPointStale)
                        await _server.RecursiveResolveIPAddressAsync(cancellationToken: cancellationToken, allowPrivateNameServers: _allowPrivateNameServers);

                    socket = new Socket(_server.IPEndPoint!.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                    switch (_server.IPEndPoint.AddressFamily)
                    {
                        case AddressFamily.InterNetwork:
                            Tuple<IPEndPoint, byte[]?>? ipv4SourceEP = IPAddress.IsLoopback(_server.IPEndPoint.Address) ? null : GetIPv4SourceEP();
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
                            Tuple<IPEndPoint, byte[]?>? ipv6SourceEP = IPAddress.IsLoopback(_server.IPEndPoint.Address) ? null : GetIPv6SourceEP();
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
                        await socket!.ConnectAsync(_server.IPEndPoint, cancellationToken1);
                    }, 30000, cancellationToken);
                }
                else
                {
                    socket = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return _proxy.ConnectAsync(_server.EndPoint, cancellationToken1);
                    }, 30000, cancellationToken);
                }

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

                _socket = socket;
                _tcpStream = await GetNetworkStreamAsync(socket, cancellationToken);
            }
            catch
            {
                _socket = null;
                socket?.Dispose();
                throw;
            }

            _ = ReadDnsDatagramAsync(_tcpStream);

            return _tcpStream;
        }

        private async Task ReadDnsDatagramAsync(Stream tcpStream)
        {
            try
            {
                while (true)
                {
                    //XFR must not inflate the multiplexed read idle to MaxDuration — stall mid-transfer like Quic (120s)
                    int readTimeout = HasInFlightZoneTransfer()
                        ? ASYNC_MINIMUM_RECEIVE_TIMEOUT
                        : Math.Max(_maxQueryTimeout, ASYNC_MINIMUM_RECEIVE_TIMEOUT);

                    //read response datagram
                    DnsDatagram response = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                    {
                        return DnsDatagram.ReadFromTcpAsync(tcpStream, _recvBuffer, cancellationToken1);
                    }, readTimeout, CancellationToken.None);

                    //signal response
                    if (_transactions.TryGetValue(response.Identifier, out Transaction? transaction))
                        transaction.SetResponse(response, _server);
                }
            }
            catch (Exception ex)
            {
                await _sendRequestSemaphore.WaitAsync(CancellationToken.None);
                try
                {
                    //ensure current tcp stream is same and not replaced by reconnection attempt
                    if (ReferenceEquals(tcpStream, _tcpStream))
                    {
                        bool hadZoneTransfer = false;
                        foreach (KeyValuePair<ushort, Transaction> entry in _transactions)
                        {
                            if (entry.Value.IsZoneTransfer)
                            {
                                hadZoneTransfer = true;
                                break;
                            }
                        }

                        Exception failEx = ex;
                        if (hadZoneTransfer && ((ex is TimeoutException) || (ex is OperationCanceledException)))
                            failEx = new DnsClientZoneTransferAbandonedException("Zone transfer idle timeout for name server [" + _server.ToString() + "]; connection retired.", ex);

                        tcpStream.Dispose();
                        Interlocked.CompareExchange(ref _tcpStream, null, tcpStream);

                        foreach (KeyValuePair<ushort, Transaction> transaction in _transactions)
                            transaction.Value.SetException(failEx);

                        _transactions.Clear();
                    }
                }
                finally
                {
                    _sendRequestSemaphore.Release();
                }
            }
        }

        private bool HasInFlightZoneTransfer()
        {
            foreach (KeyValuePair<ushort, Transaction> entry in _transactions)
            {
                if (entry.Value.IsZoneTransfer)
                    return true;
            }

            return false;
        }

        private async Task<bool> SendDnsDatagramAsync(DnsDatagram request, int timeout, Transaction transaction, CancellationToken cancellationToken)
        {
            if (!await _sendRequestSemaphore.WaitAsync(timeout, cancellationToken))
                return false; //timed out

            try
            {
                //RFC 8945 §4.3: the TSIG MAC covers the message ID, so an already signed query cannot be remapped onto a free ID.
                if (request.IsSigned)
                {
                    if (!_transactions.TryAdd(request.Identifier, transaction))
                        throw new IOException("Cannot change the DNS message ID of a TSIG-signed query for name server [" + _server.ToString() + "]; the identifier is already in use.");
                }
                else
                {
                    while (!_transactions.TryAdd(request.Identifier, transaction))
                        request.SetRandomIdentifier();
                }

                //get connection
                Stream tcpStream = await GetConnectionAsync(cancellationToken);

                //send request
                await request.WriteToTcpAsync(tcpStream, _sendBuffer, CancellationToken.None); //no cancellation token to prevent corrupting tcp stream data
                tcpStream.Flush();

                return true;
            }
            finally
            {
                _sendRequestSemaphore.Release();
            }
        }

        //Abandoning an XFR leaves the primary streaming on this connection; drop it so a retry cannot start mid-stream.
        //Fail every in-flight transaction — the read loop skips SetException once _tcpStream is cleared.
        private async Task RetireConnectionAfterAbandonedZoneTransferAsync(ushort requestIdentifier)
        {
            await _sendRequestSemaphore.WaitAsync(CancellationToken.None);
            try
            {
                //siblings must see a retryable IOException so pooled TCP work can move to a fresh connection
                IOException abandonedEx = new IOException("TCP connection retired after an abandoned zone transfer for name server [" + _server.ToString() + "].");

                foreach (KeyValuePair<ushort, Transaction> entry in _transactions)
                {
                    if (entry.Key == requestIdentifier)
                        entry.Value.Dispose();
                    else
                        entry.Value.SetException(abandonedEx);
                }

                _transactions.Clear();

                Stream? tcpStream = _tcpStream;
                if (tcpStream is not null)
                {
                    tcpStream.Dispose();
                    Interlocked.CompareExchange(ref _tcpStream, null, tcpStream);
                }

                Socket? socket = _socket;
                if (socket is not null)
                {
                    socket.Dispose();
                    Interlocked.CompareExchange(ref _socket, null, socket);
                }
            }
            finally
            {
                _sendRequestSemaphore.Release();
            }
        }

        #endregion

        #region protected

        protected virtual Task<Stream> GetNetworkStreamAsync(Socket socket, CancellationToken cancellationToken)
        {
            return Task.FromResult<Stream>(new NetworkStream(socket, true));
        }

        #endregion

        #region public

        public override Task<DnsDatagram> QueryAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken)
        {
            return TrackQueryAsync(delegate () { return QueryCoreAsync(request, timeout, retries, cancellationToken); });
        }

        private async Task<DnsDatagram> QueryCoreAsync(DnsDatagram request, int timeout, int retries, CancellationToken cancellationToken)
        {
            _maxQueryTimeout = Math.Max(_maxQueryTimeout, timeout * retries);

            Task<bool>? firstSendAsyncTask = null;

            int retry = 0;
            while (retry < retries) //retry loop
            {
                cancellationToken.ThrowIfCancellationRequested();

                retry++;

                Transaction? transaction = null;

                try
                {
                    transaction = new Transaction(request);

                    Task<bool> sendAsyncTask = SendDnsDatagramAsync(request, timeout, transaction, cancellationToken);
                    if (firstSendAsyncTask is null)
                        firstSendAsyncTask = sendAsyncTask;

                    //wait for request with timeout
                    using (CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource())
                    {
                        await using (CancellationTokenRegistration ctr = cancellationToken.Register(timeoutCancellationTokenSource.Cancel))
                        {
                            if ((await Task.WhenAny(sendAsyncTask, Task.Delay(timeout, timeoutCancellationTokenSource.Token)) != sendAsyncTask) && (sendAsyncTask.Status != TaskStatus.RanToCompletion))
                            {
                                //an abandoned in-flight XFR write leaves the primary streaming — retire before retry
                                if (request.IsZoneTransfer)
                                    await RetireConnectionAfterAbandonedZoneTransferAsync(request.Identifier);

                                continue; //send timed out; retry
                            }
                        }

                        timeoutCancellationTokenSource.Cancel(); //to stop delay task
                    }

                    if (!await sendAsyncTask)
                        continue; //semaphone wait timed out; retry

                    //zone transfers wait up to MaxDuration; normal queries use per-attempt timeout
                    int responseTimeout = request.IsZoneTransfer
                        ? (int)Math.Min(int.MaxValue, DnsZoneTransferLimits.Default.MaxDuration.TotalMilliseconds)
                        : timeout;

                    //wait for response with timeout
                    using (CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource())
                    {
                        await using (CancellationTokenRegistration ctr = cancellationToken.Register(timeoutCancellationTokenSource.Cancel))
                        {
                            Task responseTask = transaction.Response;
                            Task delayTask = Task.Delay(responseTimeout, timeoutCancellationTokenSource.Token);
                            Task completed = await Task.WhenAny(responseTask, delayTask);

                            if ((completed != responseTask) && (responseTask.Status != TaskStatus.RanToCompletion))
                            {
                                if (cancellationToken.IsCancellationRequested)
                                {
                                    if (request.IsZoneTransfer)
                                        await RetireConnectionAfterAbandonedZoneTransferAsync(request.Identifier);

                                    cancellationToken.ThrowIfCancellationRequested();
                                }

                                if (request.IsZoneTransfer)
                                {
                                    await RetireConnectionAfterAbandonedZoneTransferAsync(request.Identifier);
                                    //do not resend the same TSIG-signed request — Time Signed is already past MaxTsigFudge after MaxDuration
                                    throw new DnsClientZoneTransferAbandonedException("Zone transfer exceeded MaxDuration for name server [" + _server.ToString() + "]; connection retired.");
                                }

                                continue; //timed out; retry
                            }
                        }

                        timeoutCancellationTokenSource.Cancel(); //to stop delay task
                    }

                    DnsDatagram response = await transaction.Response; //await again for any exception to be rethrown

                    ValidateResponse(request, response);

                    return response;
                }
                catch (IOException)
                {
                    if (retry == retries)
                        throw;

                    //retry
                }
                catch (TimeoutException)
                {
                    //read response task timed out; retry
                }
                catch (ObjectDisposedException)
                {
                    //connection is closed; retry
                }
                finally
                {
                    if (transaction is not null)
                    {
                        //Only this attempt's transaction. A signed query that lost the ID race must not drop the transaction that already owns it.
                        _transactions.TryRemove(new KeyValuePair<ushort, Transaction>(request.Identifier, transaction));
                        transaction.Dispose();
                    }
                }
            }

            if ((firstSendAsyncTask is not null) && firstSendAsyncTask.IsFaulted)
                await firstSendAsyncTask; //await to throw relevent exception

            throw new DnsClientNoResponseException("DnsClient failed to resolve the request" + (request.Question.Count > 0 ? " '" + request.Question[0].ToString() + "'" : "") + ": request timed out for name server [" + _server.ToString() + "].");
        }

        #endregion

        #region properties

        #endregion

        class Transaction : IDisposable
        {
            #region variables

            readonly DnsDatagram _request;

            readonly Stopwatch _stopwatch = new Stopwatch();
            readonly TaskCompletionSource<DnsDatagram> _responseTask = new TaskCompletionSource<DnsDatagram>();

            DnsDatagram? _firstResponse;
            DnsDatagram? _lastResponse;
            readonly DnsZoneTransferTracker? _zoneTransferTracker;
            bool _completed;

            #endregion

            #region constructor

            public Transaction(DnsDatagram request)
            {
                _request = request;

                if (request.IsZoneTransfer)
                    _zoneTransferTracker = new DnsZoneTransferTracker(request);

                _stopwatch.Start();
            }

            #endregion

            #region IDisposable

            bool _disposed;

            protected void Dispose(bool disposing)
            {
                if (_disposed)
                    return;

                if (disposing)
                {
                    if (_responseTask is not null)
                        _responseTask.TrySetCanceled(CancellationToken.None);
                }

                _disposed = true;
            }

            public void Dispose()
            {
                Dispose(true);
            }

            #endregion

            #region public

            public void SetResponse(DnsDatagram response, NameServerAddress server)
            {
                if (_completed)
                    return;

                    if (_request.IsZoneTransfer)
                    {
                        //limits are enforced by the tracker; a violation throws and the read loop tears down the connection and fails the transaction
                        bool isLastResponse = _zoneTransferTracker!.Add(response);
                        response.MarkReceivedAtUtc(DateTime.UtcNow);

                        if (_firstResponse is null)
                            _firstResponse = response;
                        else
                            _lastResponse!.NextDatagram = response;

                        _lastResponse = response;

                    if (isLastResponse)
                    {
                        _completed = true;
                        _stopwatch.Stop();

                        _firstResponse.SetMetadata(server, _stopwatch.Elapsed.TotalMilliseconds);

                        //set result in another thread to avoid blocking read task causing deadlock
                        _ = Task.Factory.StartNew(delegate ()
                        {
                            _responseTask.TrySetResult(_firstResponse);
                        }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
                    }
                }
                else
                {
                    _completed = true;
                    _stopwatch.Stop();

                    response.SetMetadata(server, _stopwatch.Elapsed.TotalMilliseconds);

                    //set result in another thread to avoid blocking read task causing deadlock
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        _responseTask.TrySetResult(response);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
                }
            }

            public void SetException(Exception ex)
            {
                if (_completed)
                    return;

                //set exception in another thread to avoid blocking read task causing deadlock
                _ = Task.Factory.StartNew(delegate ()
                {
                    _responseTask.TrySetException(ex);
                }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
            }

            #endregion

            #region properties

            public Task<DnsDatagram> Response
            { get { return _responseTask.Task; } }

            public bool IsZoneTransfer
            { get { return _request.IsZoneTransfer; } }

            #endregion
        }
    }
}
