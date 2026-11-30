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
using TechnitiumLibrary;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net
{
    public static class SocketExtensions
    {
        #region variables

        readonly static IPEndPoint IPEndPointAny = new IPEndPoint(IPAddress.Any, 0);
        readonly static IPEndPoint IPEndPointIPv6Any = new IPEndPoint(IPAddress.IPv6Any, 0);

        #endregion

        #region private

        internal static IPEndPoint GetEndPointAnyFor(AddressFamily addressFamily)
        {
            switch (addressFamily)
            {
                case AddressFamily.InterNetwork:
                    return IPEndPointAny;

                case AddressFamily.InterNetworkV6:
                    return IPEndPointIPv6Any;

                default:
                    throw new NotSupportedException("Address Family not supported.");
            }
        }

        #endregion

        #region static

        public static void Connect(this Socket socket, string host, int port, int timeout)
        {
            IAsyncResult result = socket.BeginConnect(host, port, null, null);

            try
            {
                if (!result.AsyncWaitHandle.WaitOne(timeout))
                {
                    socket.Dispose();
                    throw new SocketException((int)SocketError.TimedOut);
                }

                socket.EndConnect(result);
            }
            finally
            {
                result.AsyncWaitHandle.Dispose();
            }
        }

        public static void Connect(this Socket socket, IPAddress address, int port, int timeout)
        {
            Connect(socket, new IPEndPoint(address, port), timeout);
        }

        public static void Connect(this Socket socket, EndPoint ep, int timeout)
        {
            IAsyncResult result = socket.BeginConnect(ep, null, null);

            try
            {
                if (!result.AsyncWaitHandle.WaitOne(timeout))
                {
                    socket.Dispose();
                    throw new SocketException((int)SocketError.TimedOut);
                }

                socket.EndConnect(result);
            }
            finally
            {
                result.AsyncWaitHandle.Dispose();
            }
        }

        public static async Task<int> UdpQueryAsync(this Socket socket, ArraySegment<byte> request, ArraySegment<byte> response, IPEndPoint remoteEP, int timeout = 2000, int retries = 1, bool expBackoffTimeout = false, Func<int, bool>? isResponseValid = null, CancellationToken cancellationToken = default)
        {
            EndPoint epAny = GetEndPointAnyFor(remoteEP.AddressFamily);

            async Task<int> ReceiveFromAsync(CancellationToken cancellationToken)
            {
                while (true)
                {
                    SocketReceiveFromResult result = await socket.ReceiveFromAsync(response, SocketFlags.None, epAny, cancellationToken);

                    if (remoteEP.Equals(result.RemoteEndPoint) && ((isResponseValid is null) || isResponseValid(result.ReceivedBytes)))
                        return result.ReceivedBytes; //got valid response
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
                    await socket.SendToAsync(request, SocketFlags.None, remoteEP, cancellationToken);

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

                //the receive may still be pending and writing into the caller's response buffer: wait for it to finish before returning so
                //that the caller can safely return the buffer to the pool or reuse the socket
                await WaitForReceiveToFinishAsync(recvTask);
            }
        }

        internal static async Task WaitForReceiveToFinishAsync(Task? recvTask)
        {
            if (recvTask is null)
                return;

            try
            {
                await recvTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                //receive was cancelled
            }
            catch
            {
                //any other failure is only relevant when the receive was the awaited result, which is observed by the caller
            }
        }

        public static Task CopyToAsync(this Socket src, Socket dst, int bufferSize = 64 * 1024)
        {
            return CopyToAsync(src, dst, bufferSize, idleTimeout: null);
        }

        public static async Task CopyToAsync(this Socket src, Socket dst, int bufferSize, TimeSpan? idleTimeout)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                int bytesRead;
                int idleMilliseconds = idleTimeout.HasValue ? TaskExtensions.ToTimeoutMilliseconds(idleTimeout.Value) : 0;

                while (true)
                {
                    if (idleMilliseconds > 0)
                    {
                        bytesRead = await TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken)
                        {
                            return await src.ReceiveAsync(buffer.AsMemory(0, buffer.Length), SocketFlags.None, cancellationToken);
                        }, idleMilliseconds);
                    }
                    else
                    {
                        bytesRead = await src.ReceiveAsync(buffer, SocketFlags.None);
                    }

                    if (bytesRead < 1)
                        break;

                    if (idleMilliseconds > 0)
                    {
                        await TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken)
                        {
                            await dst.SendAsync(new ArraySegment<byte>(buffer, 0, bytesRead), SocketFlags.None, cancellationToken);
                        }, idleMilliseconds);
                    }
                    else
                    {
                        await dst.SendAsync(new ArraySegment<byte>(buffer, 0, bytesRead), SocketFlags.None);
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }

        public static Task PipeToAsync(this Socket socket1, Socket socket2, int bufferSize = 64 * 1024)
        {
            return PipeToAsync(socket1, socket2, bufferSize, idleTimeout: null);
        }

        // Copies src to dst until clean EOF. When a watchdog is supplied, it is shared with the opposite direction: any byte moved in either
        // direction resets it, and once it fires the copy fails with TimeoutException instead of waiting on a per-direction idle timer.
        internal static async Task CopyWithWatchdogAsync(Socket src, Socket dst, int bufferSize, IdleWatchdog? watchdog)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                while (true)
                {
                    int bytesRead;

                    try
                    {
                        if (watchdog is null)
                            bytesRead = await src.ReceiveAsync(buffer.AsMemory(0, buffer.Length), SocketFlags.None);
                        else
                            bytesRead = await src.ReceiveAsync(buffer.AsMemory(0, buffer.Length), SocketFlags.None, watchdog.Token);
                    }
                    catch (OperationCanceledException) when ((watchdog is not null) && watchdog.IsIdle)
                    {
                        throw new TimeoutException();
                    }

                    if (bytesRead < 1)
                        break; //clean EOF

                    watchdog?.Touch();

                    try
                    {
                        if (watchdog is null)
                            await dst.SendAsync(new ArraySegment<byte>(buffer, 0, bytesRead), SocketFlags.None);
                        else
                            await dst.SendAsync(buffer.AsMemory(0, bytesRead), SocketFlags.None, watchdog.Token);
                    }
                    catch (OperationCanceledException) when ((watchdog is not null) && watchdog.IsIdle)
                    {
                        throw new TimeoutException();
                    }

                    watchdog?.Touch();
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }

        public static async Task PipeToAsync(this Socket socket1, Socket socket2, int bufferSize, TimeSpan? idleTimeout)
        {
            //one watchdog for the whole pipe: traffic in either direction keeps both directions alive
            using IdleWatchdog? watchdog = (idleTimeout.HasValue && (idleTimeout.Value.TotalMilliseconds >= 1)) ? new IdleWatchdog(idleTimeout.Value) : null;

            Exception? firstFault = null;

            void Abort()
            {
                //tear down both ends so the opposite direction cannot linger half-open
                try { socket1.Dispose(); } catch { }
                try { socket2.Dispose(); } catch { }
            }

            async Task CopyAsync(Socket src, Socket dst)
            {
                try
                {
                    await CopyWithWatchdogAsync(src, dst, bufferSize, watchdog);
                }
                catch (Exception ex)
                {
                    //idle timeout or I/O failure: never half-close, abort both sockets and report the original failure
                    Interlocked.CompareExchange(ref firstFault, ex, null);
                    Abort();
                    return;
                }

                //half-close only after a clean EOF from src
                try
                {
                    if (dst.Connected)
                        dst.Shutdown(SocketShutdown.Send);
                }
                catch
                { }
            }

            await Task.WhenAll(CopyAsync(socket1, socket2), CopyAsync(socket2, socket1));

            Exception? fault = Volatile.Read(ref firstFault);
            if (fault is not null)
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(fault).Throw();
        }
        #endregion
    }
}
