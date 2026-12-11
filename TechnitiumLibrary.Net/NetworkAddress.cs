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
using System.IO;
using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Net
{
    public class NetworkAddress : IEquatable<NetworkAddress>
    {
        #region variables

        static readonly char[] _slashSeparator = new char[] { '/' };

        readonly IPAddress _address;
        readonly byte _prefixLength;

        #endregion

        #region constructor

        private NetworkAddress(IPAddress address, byte prefixLength, bool validate, bool mapIPv4MappedToIPv4)
        {
            if (validate)
            {
                if (prefixLength < 0)
                    throw new ArgumentOutOfRangeException(nameof(prefixLength));

                switch (address.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        if (prefixLength > 32)
                            throw new ArgumentOutOfRangeException(nameof(prefixLength));

                        break;

                    case AddressFamily.InterNetworkV6:
                        if (prefixLength > 128)
                            throw new ArgumentOutOfRangeException(nameof(prefixLength));

                        break;

                    default:
                        throw new NotSupportedException("Address Family not supported.");
                }
            }

            // Store mapped IPv6 as IPv4 so ACL peers mapped in IsAddressAllowed can match.
            // Dns64 excludedIpv6 (and similar) must keep ::ffff:0:0/96 as IPv6 — pass mapIPv4MappedToIPv4: false.
            if (mapIPv4MappedToIPv4 && address.IsIPv4MappedToIPv6)
            {
                // A prefix shorter than 96 spans more than the mapped IPv4 space, so it cannot be narrowed to IPv4 without widening the match to 0.0.0.0/0.
                if (prefixLength < 96)
                    throw new ArgumentOutOfRangeException(nameof(prefixLength), "A mapped IPv6 address requires a prefix length of at least 96.");

                address = address.MapToIPv4();
                prefixLength = (byte)(prefixLength - 96);
            }

            _address = address.GetNetworkAddress(prefixLength);
            _prefixLength = prefixLength;
        }

        public NetworkAddress(IPAddress address, byte prefixLength)
            : this(address, prefixLength, true, true)
        { }

        public NetworkAddress(IPAddress address, byte prefixLength, bool mapIPv4MappedToIPv4)
            : this(address, prefixLength, true, mapIPv4MappedToIPv4)
        { }

        #endregion

        #region static

        public static NetworkAddress Parse(string network)
        {
            return Parse(network, true);
        }

        public static NetworkAddress Parse(string network, bool mapIPv4MappedToIPv4)
        {
            if (TryParse(network, mapIPv4MappedToIPv4, out NetworkAddress? networkAddress))
                return networkAddress;

            throw new FormatException("Invalid network address was specified: " + network);
        }

        public static bool TryParse(string network, [NotNullWhen(true)] out NetworkAddress? networkAddress)
        {
            return TryParse(network, true, out networkAddress);
        }

        public static bool TryParse(string network, bool mapIPv4MappedToIPv4, [NotNullWhen(true)] out NetworkAddress? networkAddress)
        {
            string[] parts = network.Split(_slashSeparator, 2);

            // An ACL entry is a bare address: IPAddress.TryParse also accepts "[::1]" and a "%scope" suffix, neither of which belongs in a network.
            if (parts[0].AsSpan().IndexOfAny('[', ']', '%') >= 0)
            {
                networkAddress = null;
                return false;
            }

            if (!IPAddress.TryParse(parts[0], out IPAddress? address))
            {
                networkAddress = null;
                return false;
            }

            bool prefixSpecified = parts.Length > 1;
            byte prefixLength = 0;

            if (prefixSpecified && !byte.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength))
            {
                networkAddress = null;
                return false;
            }

            switch (address.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    // IPAddress.TryParse accepts shorthand such as "10", "127.1" or "0x7f.1"; an ACL entry must spell all four decimal octets.
                    if (!IsDottedQuadIPv4(parts[0]))
                    {
                        networkAddress = null;
                        return false;
                    }

                    if (!prefixSpecified)
                        prefixLength = 32;
                    else if (prefixLength > 32)
                    {
                        networkAddress = null;
                        return false;
                    }

                    break;

                case AddressFamily.InterNetworkV6:
                    // A dotted tail (e.g. "::ffff:10.0.0.1") must follow the same strict dotted-quad rule as plain IPv4 (no leading zeros).
                    if (parts[0].Contains('.') && !IsDottedQuadIPv4(parts[0].Substring(parts[0].LastIndexOf(':') + 1)))
                    {
                        networkAddress = null;
                        return false;
                    }

                    if (!prefixSpecified)
                        prefixLength = 128;
                    else if (prefixLength > 128)
                    {
                        networkAddress = null;
                        return false;
                    }
                    else if (address.IsIPv4MappedToIPv6 && (prefixLength < 96))
                    {
                        networkAddress = null;
                        return false;
                    }

                    break;

                default:
                    networkAddress = null;
                    return false;
            }

            networkAddress = new NetworkAddress(address, prefixLength, false, mapIPv4MappedToIPv4);
            return true;
        }

        static bool IsDottedQuadIPv4(string value)
        {
            int octets = 0;
            int digits = 0;
            int octetValue = 0;

            foreach (char c in value)
            {
                if (c == '.')
                {
                    if (digits == 0)
                        return false;

                    octets++;
                    digits = 0;
                    octetValue = 0;
                }
                else if ((c >= '0') && (c <= '9'))
                {
                    // A leading zero (e.g. "010") is read as octal by some parsers and decimal by others, so an ACL entry must not use one.
                    if ((digits == 1) && (octetValue == 0))
                        return false;

                    digits++;
                    octetValue = (octetValue * 10) + (c - '0');

                    if ((digits > 3) || (octetValue > 255))
                        return false;
                }
                else
                {
                    return false;
                }
            }

            return (octets == 3) && (digits > 0);
        }

        public static NetworkAddress ReadFrom(BinaryReader bR)
        {
            return ReadFrom(bR.BaseStream);
        }

        public static NetworkAddress ReadFrom(Stream s)
        {
            IPAddress address = IPAddressExtensions.ReadFrom(s);
            byte prefixLength = s.ReadByteValue();

            try
            {
                return new NetworkAddress(address, prefixLength, true);
            }
            catch (ArgumentOutOfRangeException ex)
            {
                throw new InvalidDataException("Invalid NetworkAddress prefix length.", ex);
            }
        }

        #endregion

        #region public

        public IPAddress GetLastAddress()
        {
            switch (_address.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    {
                        if (_prefixLength == 0)
                            return IPAddress.Broadcast;

                        uint addr = _address.ConvertIpToNumber();
                        uint hostMask = ~(0xFFFFFFFFu << (32 - _prefixLength));
                        uint broadcast = addr | hostMask;

                        return IPAddressExtensions.ConvertNumberToIp(broadcast);
                    }

                case AddressFamily.InterNetworkV6:
                    {
                        Span<byte> network = stackalloc byte[16];
                        if (!_address.TryWriteBytes(network, out _))
                            throw new InvalidOperationException();

                        Span<byte> broadcast = stackalloc byte[16];
                        int copyBytes = _prefixLength / 8;
                        int balanceBits = _prefixLength - (copyBytes * 8);

                        network.Slice(0, copyBytes).CopyTo(broadcast);

                        if (balanceBits > 0)
                        {
                            broadcast[copyBytes] = (byte)(network[copyBytes] | ~(0xFF << (8 - balanceBits)));
                            copyBytes++;
                        }

                        for (int i = copyBytes; i < 16; i++)
                            broadcast[i] = 0xFF;

                        return new IPAddress(broadcast);
                    }

                default:
                    throw new NotSupportedException();
            }
        }

        public bool Contains(IPAddress address)
        {
            if (address is null)
                return false;

            //ACL networks store mapped IPv6 as IPv4 — remap candidates to match.
            //IPv6 networks kept as-is (Dns64 ::ffff:0:0/96) must compare against the IPv6 form.
            if ((_address.AddressFamily == AddressFamily.InterNetwork) && address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            if (_address.AddressFamily != address.AddressFamily)
                return false;

            // Compare address bytes so IPv6 ScopeId cannot bypass a /128 deny rule.
            IPAddress network = address.GetNetworkAddress(_prefixLength);
            Span<byte> stored = stackalloc byte[16];
            Span<byte> candidate = stackalloc byte[16];
            if (!_address.TryWriteBytes(stored, out int storedLength) || !network.TryWriteBytes(candidate, out int candidateLength))
                return false;

            if (storedLength != candidateLength)
                return false;

            return stored.Slice(0, storedLength).SequenceEqual(candidate.Slice(0, candidateLength));
        }

        public void WriteTo(BinaryWriter bW)
        {
            WriteTo(bW.BaseStream);
        }

        public void WriteTo(Stream s)
        {
            _address.WriteTo(s);
            s.WriteByte(_prefixLength);
        }

        public bool Equals(NetworkAddress? other)
        {
            if (other is null)
                return false;

            if (ReferenceEquals(this, other))
                return true;

            if (_prefixLength != other._prefixLength)
                return false;

            if (!_address.Equals(other._address))
                return false;

            return true;
        }

        public override bool Equals(object? obj)
        {
            if (obj is NetworkAddress other)
                return Equals(other);

            return false;
        }

        public override string ToString()
        {
            switch (_address.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    if (_prefixLength == 32)
                        return _address.ToString();

                    break;

                case AddressFamily.InterNetworkV6:
                    if (_prefixLength == 128)
                        return _address.ToString();

                    break;
            }

            return _address.ToString() + "/" + _prefixLength;
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(_address, _prefixLength);
        }

        #endregion

        #region properties

        public AddressFamily AddressFamily
        { get { return _address.AddressFamily; } }

        public IPAddress Address
        { get { return _address; } }

        public byte PrefixLength
        { get { return _prefixLength; } }

        public bool IsHostAddress
        {
            get
            {
                switch (_address.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        return _prefixLength == 32;

                    case AddressFamily.InterNetworkV6:
                        return _prefixLength == 128;

                    default:
                        throw new InvalidOperationException();
                }
            }
        }

        #endregion
    }
}
