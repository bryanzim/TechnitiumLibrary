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
using System.Net;

namespace TechnitiumLibrary.Net.Proxy
{
    // Compares proxies by configuration (type, end point, credential and via proxy chain) instead of object identity, so that equal proxy
    // configurations that were created as distinct objects share one pool bucket instead of multiplying it. NetProxy itself keeps reference
    // equality since it owns resources (it is disposable) and is mutable.
    internal sealed class NetProxyPoolKeyComparer : IEqualityComparer<NetProxy>
    {
        public static readonly NetProxyPoolKeyComparer Instance = new NetProxyPoolKeyComparer();

        const int MAX_VIA_DEPTH = 32;

        public bool Equals(NetProxy? x, NetProxy? y)
        {
            if (ReferenceEquals(x, y))
                return true;

            if ((x is null) || (y is null))
                return false;

            for (int depth = 0; depth < MAX_VIA_DEPTH; depth++)
            {
                if (!EqualsSingle(x, y))
                    return false;

                x = x.ViaProxy;
                y = y.ViaProxy;

                if (ReferenceEquals(x, y))
                    return true;

                if ((x is null) || (y is null))
                    return false;
            }

            return false; //chain too deep to be a sane configuration; do not treat as equal
        }

        // The hash only uses the immutable parts (type and end point) so it stays stable if credential or via proxy is changed later.
        public int GetHashCode(NetProxy obj)
        {
            return HashCode.Combine(obj.Type, obj.ProxyEndPoint);
        }

        static bool EqualsSingle(NetProxy x, NetProxy y)
        {
            if (x.Type != y.Type)
                return false;

            if (!Equals(x.ProxyEndPoint, y.ProxyEndPoint))
                return false;

            NetworkCredential? cx = x.Credential;
            NetworkCredential? cy = y.Credential;

            if (ReferenceEquals(cx, cy))
                return true;

            if ((cx is null) || (cy is null))
                return false;

            return string.Equals(cx.UserName, cy.UserName, StringComparison.Ordinal)
                && string.Equals(cx.Password, cy.Password, StringComparison.Ordinal)
                && string.Equals(cx.Domain, cy.Domain, StringComparison.Ordinal);
        }
    }
}
