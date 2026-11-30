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

            while (true)
            {
                SourceState state = _states.GetOrAdd(key, _ => new SourceState());
                Volatile.Write(ref state.LastUsedTick, Environment.TickCount64);
                TrimIfNeeded(key);
                state.Gate.Wait();
                try
                {
                    if (Volatile.Read(ref state.Evicted) != 0)
                        continue;

                    if (IsBlocked(state))
                        return false;

                    return FinishAuthenticate(state, _inner.Authenticate(username, password, clientAddress));
                }
                finally
                {
                    state.Gate.Release();
                }
            }
        }

        public async Task<bool> AuthenticateAsync(string username, string password, IPAddress? clientAddress, CancellationToken cancellationToken = default)
        {
            string? key = ClientKey(clientAddress);
            if (key is null)
                return await _inner.AuthenticateAsync(username, password, clientAddress, cancellationToken).ConfigureAwait(false);

            while (true)
            {
                SourceState state = _states.GetOrAdd(key, _ => new SourceState());
                Volatile.Write(ref state.LastUsedTick, Environment.TickCount64);
                TrimIfNeeded(key);
                await state.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    if (Volatile.Read(ref state.Evicted) != 0)
                        continue;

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

        // Evict oldest idle, unblocked states only. Never dispose a gate another caller may still hold:
        // mark Evicted and drop from the map; callers that raced see Evicted and retry on a fresh state.
        void TrimIfNeeded(string protectKey)
        {
            if (_states.Count <= _maxTrackedClients)
                return;

            List<(string Key, SourceState State, long LastUsed)> idle = new List<(string, SourceState, long)>();
            foreach (KeyValuePair<string, SourceState> kv in _states)
            {
                if (string.Equals(kv.Key, protectKey, StringComparison.Ordinal))
                    continue;

                SourceState state = kv.Value;
                if (Volatile.Read(ref state.Evicted) != 0)
                    continue;

                if (IsBlocked(state))
                    continue;

                // CurrentCount == 1 means no caller holds the gate.
                if (state.Gate.CurrentCount != 1)
                    continue;

                idle.Add((kv.Key, state, Volatile.Read(ref state.LastUsedTick)));
            }

            idle.Sort(static (a, b) => a.LastUsed.CompareTo(b.LastUsed));

            int over = _states.Count - _maxTrackedClients;
            int removeCount = Math.Max(over, Math.Min(idle.Count, _states.Count / 2));

            for (int i = 0; (i < idle.Count) && (removeCount > 0); i++)
            {
                (string key, SourceState state, _) = idle[i];

                // Re-check under the gate so an in-flight Authenticate is never evicted mid-use.
                if (!state.Gate.Wait(0))
                    continue;

                try
                {
                    if (Volatile.Read(ref state.Evicted) != 0)
                        continue;

                    if (IsBlocked(state))
                        continue;

                    if (!_states.TryRemove(key, out SourceState? removed) || !ReferenceEquals(removed, state))
                        continue;

                    Volatile.Write(ref state.Evicted, 1);
                    removeCount--;
                    // Intentionally do not Dispose: waiters observe Evicted and retry with a new SourceState.
                }
                finally
                {
                    state.Gate.Release();
                }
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
            public long LastUsedTick;
            public int Evicted;
        }
    }
}
