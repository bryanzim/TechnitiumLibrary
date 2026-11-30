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
using System.Threading;

namespace TechnitiumLibrary.Net.Proxy
{
    // Cancels its token once no traffic has been reported in either direction for the idle period.
    // One watchdog is shared by every copy loop of a session so activity in one direction keeps the session alive.
    internal sealed class IdleWatchdog : IDisposable
    {
        internal static readonly TimeSpan MaxIdleTimeout = TimeSpan.FromMilliseconds(int.MaxValue);

        readonly CancellationTokenSource _cts = new CancellationTokenSource();
        readonly CancellationToken _token;
        readonly TimeSpan _idleTimeout;
        int _disposed;

        public IdleWatchdog(TimeSpan idleTimeout)
        {
            if (idleTimeout <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(idleTimeout));

            // CancelAfter throws for a period beyond about 49 days (for example TimeSpan.MaxValue); about 24.8 days is effectively "never" for an idle timer.
            _idleTimeout = (idleTimeout > MaxIdleTimeout) ? MaxIdleTimeout : idleTimeout;
            _token = _cts.Token; // captured so a copy loop still running after Dispose reads a cancelled token instead of hitting a disposed source
            _cts.CancelAfter(_idleTimeout);
        }

        public CancellationToken Token
        { get { return _token; } }

        public bool IsIdle
        { get { return _token.IsCancellationRequested; } }

        public void Touch()
        {
            if (Volatile.Read(ref _disposed) != 0)
                return;

            try
            {
                _cts.CancelAfter(_idleTimeout);
            }
            catch (ObjectDisposedException)
            { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            try
            {
                _cts.Cancel();
            }
            catch
            { }

            _cts.Dispose();
        }
    }
}
