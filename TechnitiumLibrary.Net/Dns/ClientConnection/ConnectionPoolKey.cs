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
using System.Collections.Generic;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns.ClientConnection
{
    // Pools must isolate connections by private-NS re-resolve policy so a permissive DnsClient cannot share a connection
    // that a restrictive client later uses for stale endpoint re-resolution.
    internal readonly struct ConnectionPoolKey : IEquatable<ConnectionPoolKey>
    {
        public readonly NetProxy Proxy;
        public readonly bool AllowPrivateNameServers;

        public ConnectionPoolKey(NetProxy? proxy, bool allowPrivateNameServers)
        {
            Proxy = proxy ?? NetProxy.NONE;
            AllowPrivateNameServers = allowPrivateNameServers;
        }

        public bool Equals(ConnectionPoolKey other)
        {
            return (AllowPrivateNameServers == other.AllowPrivateNameServers)
                && NetProxyPoolKeyComparer.Instance.Equals(Proxy, other.Proxy);
        }

        public override bool Equals(object? obj)
        {
            return (obj is ConnectionPoolKey other) && Equals(other);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(NetProxyPoolKeyComparer.Instance.GetHashCode(Proxy), AllowPrivateNameServers);
        }
    }

    internal sealed class ConnectionPoolKeyComparer : IEqualityComparer<ConnectionPoolKey>
    {
        public static readonly ConnectionPoolKeyComparer Instance = new ConnectionPoolKeyComparer();

        public bool Equals(ConnectionPoolKey x, ConnectionPoolKey y)
        {
            return x.Equals(y);
        }

        public int GetHashCode(ConnectionPoolKey obj)
        {
            return obj.GetHashCode();
        }
    }
}
