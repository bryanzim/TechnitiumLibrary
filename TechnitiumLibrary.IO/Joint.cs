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
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.IO
{
    public class Joint : IDisposable
    {
        #region events

        public event EventHandler? Disposing;

        #endregion

        #region variables

        readonly Stream _stream1;
        readonly Stream _stream2;

        // A joint with an idle timeout is closed once no data moved in either direction for that long. Without one (the default) the joint lives until a stream ends or fails.
        readonly TimeSpan? _idleTimeout;
        CancellationTokenSource? _idleCts;

        int _started;

        #endregion

        #region constructor

        public Joint(Stream stream1, Stream stream2, TimeSpan? idleTimeout = null)
        {
            if (idleTimeout.HasValue && (idleTimeout.Value <= TimeSpan.Zero))
                throw new ArgumentOutOfRangeException(nameof(idleTimeout));

            _stream1 = stream1;
            _stream2 = stream2;
            _idleTimeout = idleTimeout;
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        bool _disposed = false;
        int _remainingCopies = 2;
        readonly object _disposeLock = new object();

        protected virtual void Dispose(bool disposing)
        {
            lock (_disposeLock)
            {
                if (_disposed)
                    return;

                _disposed = true; //set true before event call to prevent loop

                if (disposing)
                {
                    // A throwing Disposing handler must not leave the streams (and their sockets) open.
                    try
                    {
                        Disposing?.Invoke(this, EventArgs.Empty);
                    }
                    finally
                    {
                        try
                        {
                            _stream1?.Dispose();
                        }
                        finally
                        {
                            try
                            {
                                _stream2?.Dispose();
                            }
                            finally
                            {
                                _idleCts?.Dispose();
                            }
                        }
                    }
                }
            }
        }

        #endregion

        #region private

        static void ShutdownSend(Stream destination)
        {
            Socket? socket = null;

            if (destination is NetworkStream networkStream)
                socket = networkStream.Socket;

            if (socket is null)
                return;

            try
            {
                if (socket.Connected)
                    socket.Shutdown(SocketShutdown.Send);
            }
            catch
            { }
        }

        private void TouchIdle()
        {
            try
            {
                _idleCts?.CancelAfter(_idleTimeout!.Value);
            }
            catch (ObjectDisposedException)
            { }
        }

        private async Task CopyWithIdleTimeoutAsync(Stream src, Stream dst, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[16 * 1024];

            while (true)
            {
                int bytesRead = await src.ReadAsync(buffer.AsMemory(), cancellationToken);
                if (bytesRead < 1)
                    return;

                TouchIdle();

                await dst.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);
                TouchIdle();
            }
        }

        private async Task CopyToAsync(Stream src, Stream dst)
        {
            try
            {
                if (_idleCts is null)
                    await src.CopyToAsync(dst);
                else
                    await CopyWithIdleTimeoutAsync(src, dst, _idleCts.Token);

                await dst.FlushAsync();
                ShutdownSend(dst);
            }
            catch
            {
                Dispose();
                throw;
            }
            finally
            {
                if (Interlocked.Decrement(ref _remainingCopies) == 0)
                    Dispose();
            }
        }

        #endregion

        #region public

        /// <summary>
        /// Starts copying in both directions.
        /// </summary>
        /// <exception cref="InvalidOperationException">The joint was already started. A second start would run duplicate copy loops on the same streams and corrupt the data and the remaining-copies count that disposes the joint.</exception>
        public void Start()
        {
            if (Interlocked.Exchange(ref _started, 1) != 0)
                throw new InvalidOperationException("The joint was already started.");

            if (_idleTimeout.HasValue && (_idleCts is null))
            {
                CancellationToken idleToken;

                lock (_disposeLock)
                {
                    if (_disposed)
                        return;

                    _idleCts = new CancellationTokenSource(_idleTimeout.Value);
                    idleToken = _idleCts.Token;
                }

                //dispose the joint itself on idle so streams that do not honor the cancellation token (blocked reads) are released too
                idleToken.Register(static state => ((Joint)state!).Dispose(), this);
            }

            _ = CopyToAsync(_stream1, _stream2);
            _ = CopyToAsync(_stream2, _stream1);
        }

        #endregion

        #region properties

        public Stream Stream1
        { get { return _stream1; } }

        public Stream Stream2
        { get { return _stream2; } }

        #endregion
    }
}
