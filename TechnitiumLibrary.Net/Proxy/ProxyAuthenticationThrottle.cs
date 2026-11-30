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
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    /// <summary>
    /// Wraps an <see cref="IProxyServerAuthenticationManager"/> and rate-limits failed guesses per client source.
    /// Uses a penalty window (no <see cref="Thread.Sleep"/>) so async proxy sessions are not pinned on the thread pool,
    /// serializes attempts per source, and groups IPv6 clients by /64 like <see cref="ProxySessionSourceLimiter"/>.
    /// </summary>
    public sealed class ProxyAuthenticationThrottle : IProxyServerAuthenticationManager
    {
        readonly IProxyServerAuthenticationManager _inner;
        readonly ConcurrentDictionary<string, SourceState> _states = new ConcurrentDictionary<string, SourceState>(StringComparer.Ordinal);
        readonly int _maxTrackedClients;
        readonly TimeSpan _minDelay;
        readonly TimeSpan _maxDelay;

        public ProxyAuthenticationThrottle(IProxyServerAuthenticationManager inner, int maxTrackedClients = 1024, TimeSpan? minDelay = null, TimeSpan? maxDelay = null)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
            _maxTrackedClients = maxTrackedClients < 1 ? 1024 : maxTrackedClients;
            _minDelay = minDelay ?? TimeSpan.FromMilliseconds(200);
            _maxDelay = maxDelay ?? TimeSpan.FromSeconds(2);

            if (_minDelay < TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(minDelay));

            if (_maxDelay < _minDelay)
                throw new ArgumentOutOfRangeException(nameof(maxDelay));
        }

        public bool Authenticate(string username, string password)
        {
            return Authenticate(username, password, clientAddress: null);
        }

        public bool Authenticate(string username, string password, IPAddress? clientAddress)
        {
            string? key = ClientKey(clientAddress);
            if (key is null)
                return _inner.Authenticate(username, password, clientAddress);

            SourceState state = _states.GetOrAdd(key, _ => new SourceState());
            TrimIfNeeded();
            state.Gate.Wait();
            try
            {
                if (IsBlocked(state))
                    return false;

                return FinishAuthenticate(state, _inner.Authenticate(username, password, clientAddress));
            }
            finally
            {
                state.Gate.Release();
            }
        }

        public async Task<bool> AuthenticateAsync(string username, string password, IPAddress? clientAddress, CancellationToken cancellationToken = default)
        {
            string? key = ClientKey(clientAddress);
            if (key is null)
                return await _inner.AuthenticateAsync(username, password, clientAddress, cancellationToken).ConfigureAwait(false);

            SourceState state = _states.GetOrAdd(key, _ => new SourceState());
            TrimIfNeeded();
            await state.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (IsBlocked(state))
                    return false;

                bool ok = await _inner.AuthenticateAsync(username, password, clientAddress, cancellationToken).ConfigureAwait(false);
                return FinishAuthenticate(state, ok);
            }
            finally
            {
                state.Gate.Release();
            }
        }

        static bool IsBlocked(SourceState state)
        {
            return Volatile.Read(ref state.BlockedUntilTick) > Environment.TickCount64;
        }

        bool FinishAuthenticate(SourceState state, bool ok)
        {
            if (IsBlocked(state))
                return false;

            if (ok)
            {
                // Successful auth ends the block but keeps a reduced failure score so a stolen session
                // cannot fully reset a hot source by alternating one good password with guesses.
                int failures = Volatile.Read(ref state.Failures);
                if (failures > 0)
                    Volatile.Write(ref state.Failures, failures / 2);
                Volatile.Write(ref state.BlockedUntilTick, 0);
                return true;
            }

            int nextFailures = Interlocked.Increment(ref state.Failures);
            long delayMs = (long)DelayFor(nextFailures).TotalMilliseconds;
            Volatile.Write(ref state.BlockedUntilTick, Environment.TickCount64 + delayMs);
            return false;
        }

        TimeSpan DelayFor(int failures)
        {
            if (failures < 1)
                return TimeSpan.Zero;

            double ms = _minDelay.TotalMilliseconds * Math.Pow(2, Math.Min(failures - 1, 8));
            if (ms > _maxDelay.TotalMilliseconds)
                ms = _maxDelay.TotalMilliseconds;

            return TimeSpan.FromMilliseconds(ms);
        }

        void TrimIfNeeded()
        {
            if (_states.Count <= _maxTrackedClients)
                return;

            int remove = _states.Count / 2;
            foreach (string key in _states.Keys)
            {
                if (remove-- <= 0)
                    break;

                if (_states.TryRemove(key, out SourceState? removed))
                    removed.Gate.Dispose();
            }
        }

        internal static string? ClientKey(IPAddress? clientAddress)
        {
            if (clientAddress is null)
                return null;

            return ProxySessionSourceLimiter.GetKey(clientAddress).ToString();
        }

        sealed class SourceState
        {
            public readonly SemaphoreSlim Gate = new SemaphoreSlim(1, 1);
            public int Failures;
            public long BlockedUntilTick;
        }
    }
}
