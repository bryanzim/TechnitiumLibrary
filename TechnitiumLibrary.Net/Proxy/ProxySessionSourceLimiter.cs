/*
Technitium Library
Copyright (C) 2025  Shreyas Zare (shreyas@technitium.com)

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
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace TechnitiumLibrary.Net.Proxy
{
    /// <summary>
    /// Caps the number of concurrent proxy sessions that a single remote source may hold, so one client cannot use up the whole
    /// server-wide session budget. IPv4-mapped IPv6 addresses count as their IPv4 address and IPv6 sources are grouped by /64.
    /// </summary>
    internal sealed class ProxySessionSourceLimiter
    {
        public const int DefaultMaxSessionsPerSource = 64;

        readonly Dictionary<IPAddress, int> _counts = new Dictionary<IPAddress, int>();
        readonly object _lock = new object();

        int _maxSessionsPerSource = DefaultMaxSessionsPerSource;

        public int MaxSessionsPerSource
        {
            get { return Volatile.Read(ref _maxSessionsPerSource); }
            set
            {
                if (value < 1)
                    throw new ArgumentOutOfRangeException(nameof(value), "Value must be at least 1.");

                Volatile.Write(ref _maxSessionsPerSource, value);
            }
        }

        public bool TryAcquire(IPAddress source)
        {
            IPAddress key = GetKey(source);
            int max = MaxSessionsPerSource;

            lock (_lock)
            {
                _counts.TryGetValue(key, out int count);

                if (count >= max)
                    return false;

                _counts[key] = count + 1;
                return true;
            }
        }

        // Accepts the session's socket; false means the source is at its cap or could not be determined (fail closed).
        public bool TryAcquire(Socket socket, out IPAddress? source)
        {
            source = null;

            try
            {
                if (socket.RemoteEndPoint is not IPEndPoint remoteEP)
                    return false;

                source = remoteEP.Address;
            }
            catch (Exception ex) when ((ex is SocketException) || (ex is ObjectDisposedException))
            {
                return false;
            }

            if (TryAcquire(source))
                return true;

            source = null;
            return false;
        }

        public void Release(IPAddress source)
        {
            IPAddress key = GetKey(source);

            lock (_lock)
            {
                if (!_counts.TryGetValue(key, out int count))
                    return;

                if (count <= 1)
                    _counts.Remove(key);
                else
                    _counts[key] = count - 1;
            }
        }

        public int GetCount(IPAddress source)
        {
            IPAddress key = GetKey(source);

            lock (_lock)
            {
                _counts.TryGetValue(key, out int count);
                return count;
            }
        }

        internal static IPAddress GetKey(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
                return address.MapToIPv4();

            if (address.AddressFamily != AddressFamily.InterNetworkV6)
                return address;

            Span<byte> bytes = stackalloc byte[16];
            address.TryWriteBytes(bytes, out _);
            bytes.Slice(8).Clear(); //group by /64

            return new IPAddress(bytes);
        }
    }
}
