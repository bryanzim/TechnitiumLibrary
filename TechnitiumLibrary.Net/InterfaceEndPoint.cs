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
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TechnitiumLibrary.Net
{
    public class InterfaceEndPoint : IPEndPoint
    {
        #region variables

        string? _interfaceName;

        #endregion

        #region constructor

        public InterfaceEndPoint(IPAddress address, int port, string? interfaceName = null)
            : base(CloneAddress(address), port)
        {
            InterfaceName = interfaceName;
        }

        static IPAddress CloneAddress(IPAddress address)
        {
            if (address is null)
                throw new ArgumentNullException(nameof(address));

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                return new IPAddress(address.GetAddressBytes(), address.ScopeId);

            return new IPAddress(address.GetAddressBytes());
        }

        #endregion

        #region static

        static bool IsNumeric(string value)
        {
            foreach (char c in value)
            {
                if ((c < '0') || (c > '9'))
                    return false;
            }

            return value.Length > 0;
        }

        public new static InterfaceEndPoint Parse(string value)
        {
            if (TryParse(value, out InterfaceEndPoint? intEP))
                return intEP;

            throw new FormatException("Failed to parse interface end point: " + value);
        }

        public static bool TryParse(string value, [NotNullWhen(true)] out InterfaceEndPoint? intEP)
        {
            //fe80::3a3a:12c9:15f4:3355
            //192.168.10.2%eth0:53
            //[fe80::3a3a:12c9:15f4:3355%eth1]:53
            //[fe80::3a3a:12c9:15f4:3355%11]:53

            string? interfaceString;
            string ipString;
            string? portString;

            int i = value.LastIndexOf(':');
            if (i < 0)
            {
                ipString = value;
                portString = null;
            }
            else
            {
                int i1 = value.IndexOf(':');
                if ((i1 == i) || (value[i - 1] == ']'))
                {
                    //only one collon or [ipv6] case; so port exist
                    ipString = value.Substring(0, i);
                    portString = value.Substring(i + 1);
                }
                else
                {
                    ipString = value;
                    portString = null;
                }
            }

            if (ipString.StartsWith('['))
            {
                if (!ipString.EndsWith(']'))
                {
                    intEP = null;
                    return false;
                }

                ipString = ipString.Substring(1, ipString.Length - 2);
            }

            int j = ipString.LastIndexOf('%');
            if (j < 0)
            {
                interfaceString = null;
            }
            else
            {
                interfaceString = ipString.Substring(j + 1);
                ipString = ipString.Substring(0, j);
            }

            if (!IPAddress.TryParse(ipString, out IPAddress? ipAddress))
            {
                intEP = null;
                return false;
            }

            int port = 0;

            if (portString != null)
            {
                if (!int.TryParse(portString, out port) || (port < 0) || (port > 65535))
                {
                    intEP = null;
                    return false;
                }
            }

            if ((interfaceString is not null) && (ipAddress.AddressFamily == AddressFamily.InterNetworkV6) && IsNumeric(interfaceString) && !uint.TryParse(interfaceString, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            {
                //scope id does not fit in an unsigned 32-bit value
                intEP = null;
                return false;
            }

            intEP = new InterfaceEndPoint(ipAddress, port, interfaceString);
            return true;
        }

        #endregion

        #region public

        public override bool Equals(object? comparand)
        {
            if (comparand is null)
                return false;

            if (ReferenceEquals(this, comparand))
                return true;

            if (comparand is InterfaceEndPoint other)
            {
                if ((_interfaceName is null) && (other._interfaceName is null))
                {
                    //consider equal
                }
                else if (_interfaceName != other._interfaceName)
                {
                    return false;
                }
            }

            return base.Equals(comparand);
        }

        public override int GetHashCode()
        {
            return base.GetHashCode();
        }

        public override string ToString()
        {
            if (_interfaceName is null)
                return base.ToString();

            switch (AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    return Address.ToString() + "%" + _interfaceName + ":" + Port.ToString();

                case AddressFamily.InterNetworkV6:
                    return "[" + Address.ToString() + "%" + _interfaceName + "]:" + Port.ToString();

                default:
                    return base.ToString();
            }
        }

        #endregion

        #region properties

        public string? InterfaceName
        {
            get { return _interfaceName; }
            set
            {
                if (string.IsNullOrEmpty(value))
                {
                    _interfaceName = null;

                    if (Address.AddressFamily == AddressFamily.InterNetworkV6)
                        Address = new IPAddress(Address.GetAddressBytes(), 0);
                }
                else if ((Address.AddressFamily == AddressFamily.InterNetworkV6) && IsNumeric(value))
                {
                    // digits only: must be a valid unsigned 32-bit scope id; never fall back to treating a numeric value as a name
                    if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint scopeId))
                        throw new ArgumentOutOfRangeException(nameof(value), "IPv6 scope id is out of range.");

                    _interfaceName = null;
                    Address = new IPAddress(Address.GetAddressBytes(), scopeId);
                }
                else
                {
                    _interfaceName = value;

                    if (Address.AddressFamily == AddressFamily.InterNetworkV6)
                        Address = new IPAddress(Address.GetAddressBytes(), 0);
                }
            }
        }

        #endregion
    }
}
