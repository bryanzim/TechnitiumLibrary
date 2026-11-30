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

namespace TechnitiumLibrary.Net.Proxy
{
    /// <summary>
    /// Wraps an <see cref="IProxyServerAuthenticationManager"/> and slows repeated failures from the same client address
    /// so online password guessing against an exposed proxy is rate-limited.
    /// </summary>
    public sealed class ProxyAuthenticationThrottle : IProxyServerAuthenticationManager
    {
        readonly IProxyServerAuthenticationManager _inner;
        readonly ConcurrentDictionary<string, FailureState> _failures = new ConcurrentDictionary<string, FailureState>(StringComparer.Ordinal);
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
            string key = ClientKey(clientAddress);

            if ((key is not null) && _failures.TryGetValue(key, out FailureState? prior))
            {
                TimeSpan delay = DelayFor(prior.Failures);
                if (delay > TimeSpan.Zero)
                    Thread.Sleep(delay);
            }

            bool ok = _inner.Authenticate(username, password, clientAddress);

            if (key is null)
                return ok;

            if (ok)
            {
                _failures.TryRemove(key, out _);
                return true;
            }

            _failures.AddOrUpdate(key,
                _ => new FailureState(1),
                (_, existing) => new FailureState(existing.Failures + 1));

            TrimIfNeeded();
            return false;
        }

        TimeSpan DelayFor(int failures)
        {
            if (failures < 1)
                return TimeSpan.Zero;

            // 200ms, 400ms, 800ms, ... capped at max
            double ms = _minDelay.TotalMilliseconds * Math.Pow(2, Math.Min(failures - 1, 8));
            if (ms > _maxDelay.TotalMilliseconds)
                ms = _maxDelay.TotalMilliseconds;

            return TimeSpan.FromMilliseconds(ms);
        }

        void TrimIfNeeded()
        {
            if (_failures.Count <= _maxTrackedClients)
                return;

            // Drop an arbitrary half when over capacity; exact LRU is unnecessary for a throttle map.
            int remove = _failures.Count / 2;
            foreach (string key in _failures.Keys)
            {
                if (remove-- <= 0)
                    break;

                _failures.TryRemove(key, out _);
            }
        }

        static string? ClientKey(IPAddress? clientAddress)
        {
            if (clientAddress is null)
                return null;

            if (clientAddress.IsIPv4MappedToIPv6)
                clientAddress = clientAddress.MapToIPv4();

            return clientAddress.ToString();
        }

        sealed class FailureState
        {
            public FailureState(int failures)
            {
                Failures = failures;
            }

            public int Failures { get; }
        }
    }
}
