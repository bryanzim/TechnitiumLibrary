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
using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Dns;

namespace TechnitiumLibrary.Net.Proxy
{
    enum NetProxyBypassItemType
    {
        Unknown = 0,
        IpAddress = 1,
        NetworkAddress = 2,
        DomainName = 3
    }

    public class NetProxyBypassItem
    {
        #region variables

        readonly string _originalValue;

        readonly NetProxyBypassItemType _type;

        readonly IPAddress? _ipAddress;
        readonly NetworkAddress? _networkAddress;
        readonly string? _domainName;

        #endregion

        #region constructor

        public NetProxyBypassItem(string value)
        {
            _originalValue = value;

            // NetworkAddress.TryParse is strict (four decimal octets, no leading zeros); raw IPAddress.TryParse would accept shorthand such as "10", "127.1" or "010.0.0.1".
            if (NetworkAddress.TryParse(value, out _networkAddress))
            {
                switch (_networkAddress.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        if (_networkAddress.PrefixLength == 32)
                        {
                            _type = NetProxyBypassItemType.IpAddress;
                            _ipAddress = _networkAddress.Address;
                            _networkAddress = null;
                            return;
                        }

                        break;

                    case AddressFamily.InterNetworkV6:
                        if (_networkAddress.PrefixLength == 128)
                        {
                            _type = NetProxyBypassItemType.IpAddress;
                            _ipAddress = _networkAddress.Address;
                            _networkAddress = null;
                            return;
                        }

                        break;
                }

                _type = NetProxyBypassItemType.NetworkAddress;
            }
            else if (IsIPAddressLiteral(value))
            {
                // looks like an IP address to the platform parser but is not a strict address: never treat it as a host name or guess which address it means
                throw new NetProxyException("Invalid proxy bypass value: " + value);
            }
            else if (DnsClient.IsDomainNameValid(value))
            {
                _type = NetProxyBypassItemType.DomainName;
                _domainName = value;
            }
            else
            {
                throw new NetProxyException("Invalid proxy bypass value: " + value);
            }
        }

        #endregion

        #region private

        private static bool IsIPAddressLiteral(string value)
        {
            int slash = value.IndexOf('/');
            string host = (slash < 0) ? value : value.Substring(0, slash);

            return IPAddress.TryParse(host, out _);
        }

        // An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the same host as the IPv4 address a.b.c.d; map it back before matching so a bypass rule cannot be sidestepped, or missed, by the address form.
        private static IPAddress NormalizeAddress(IPAddress address)
        {
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        #endregion

        #region public

        public bool IsMatching(EndPoint ep)
        {
            switch (_type)
            {
                case NetProxyBypassItemType.IpAddress:
                    if (ep is IPEndPoint ipep1)
                        return NormalizeAddress(_ipAddress!).Equals(NormalizeAddress(ipep1.Address));

                    return false;

                case NetProxyBypassItemType.NetworkAddress:
                    if (ep is IPEndPoint ipep2)
                        return _networkAddress!.Contains(NormalizeAddress(ipep2.Address));

                    return false;

                case NetProxyBypassItemType.DomainName:
                    if (ep is DomainEndPoint dep)
                    {
                        string matchDomainName = dep.Address;

                        if (_domainName.Length == matchDomainName.Length)
                            return DnsDatagram.EqualsIgnoreCaseAscii(_domainName, matchDomainName);
                        else
                            return DnsDatagram.EndsWithIgnoreCaseAscii(matchDomainName, "." + _domainName);
                    }

                    return false;

                default:
                    throw new NotSupportedException("NetProxyBypassItemType not supported.");
            }
        }

        public override string ToString()
        {
            return _originalValue;
        }

        #endregion

        #region variables

        public string Value
        { get { return _originalValue; } }

        #endregion
    }
}
