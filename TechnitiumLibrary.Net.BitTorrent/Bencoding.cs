/*
Technitium Library
Copyright (C) 2020  Shreyas Zare (shreyas@technitium.com)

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
using System.Globalization;
using System.IO;
using System.Text;

namespace TechnitiumLibrary.Net.BitTorrent
{
    public enum BencodingType
    {
        String = 0,
        Integer = 1,
        List = 2,
        Dictionary = 3
    }

    public class Bencoding
    {
        #region variables

        const int MaxNestingDepth = 64;
        const int MaxStringLength = 8 * 1024 * 1024;
        const int MaxLengthDigits = 8;
        const int MaxCollectionItems = 100000;
        internal const int MaxTotalNodes = 100000;

        readonly BencodingType _type;
        readonly object _value;

        #endregion

        #region constructor

        public Bencoding(BencodingType type, object value)
        {
            _type = type;

            switch (type)
            {
                case BencodingType.Integer:
                    _value = Convert.ToInt64(value);
                    break;

                case BencodingType.String:
                    _value = value is string text ? Encoding.Latin1.GetBytes(text) : value;
                    break;

                default:
                    _value = value;
                    break;
            }
        }

        #endregion

        #region static

        private static void EncodeInteger(long value, Stream s)
        {
            // BEP 3 requires ASCII digits and ASCII '-', independent of the current culture.
            byte[] buffer = Encoding.ASCII.GetBytes("i" + value.ToString(CultureInfo.InvariantCulture) + "e");
            s.Write(buffer, 0, buffer.Length);
        }

        private static long DecodeInteger(Stream s)
        {
            int b = s.ReadByte();
            if (b < 0)
                throw new EndOfStreamException();

            bool negative = false;
            if (b == '-')
            {
                negative = true;
                b = s.ReadByte();
                if (b < 0)
                    throw new EndOfStreamException();
            }

            if ((b < '0') || (b > '9'))
                throw new FormatException("Invalid bencoded integer.");

            // i0e is the only encoding that may use a zero digit first. i-0e and i03e are invalid.
            if (b == '0')
            {
                int end = s.ReadByte();
                if (end < 0)
                    throw new EndOfStreamException();

                if (negative || (end != 'e'))
                    throw new FormatException("Invalid bencoded integer.");

                return 0;
            }

            ulong magnitude = 0;

            while (b != 'e')
            {
                if ((b < '0') || (b > '9'))
                    throw new FormatException("Invalid bencoded integer.");

                ulong digit = (ulong)(b - '0');
                if (magnitude > ((ulong.MaxValue - digit) / 10))
                    throw new FormatException("Invalid bencoded integer.");

                magnitude = (magnitude * 10) + digit;

                b = s.ReadByte();
                if (b < 0)
                    throw new EndOfStreamException();
            }

            if (negative)
            {
                if (magnitude > ((ulong)long.MaxValue + 1UL))
                    throw new FormatException("Invalid bencoded integer.");

                if (magnitude == ((ulong)long.MaxValue + 1UL))
                    return long.MinValue;

                return -(long)magnitude;
            }

            if (magnitude > (ulong)long.MaxValue)
                throw new FormatException("Invalid bencoded integer.");

            return (long)magnitude;
        }

        private static void EncodeString(byte[] value, Stream s)
        {
            byte[] buffer = Encoding.ASCII.GetBytes(value.Length + ":");
            s.Write(buffer, 0, buffer.Length);
            s.Write(value, 0, value.Length);
        }

        private static byte[] DecodeString(Stream s, byte preByte)
        {
            int digitCount = 0;
            int stringLength = 0;

            while (preByte != 58) //:
            {
                if ((preByte < (byte)'0') || (preByte > (byte)'9'))
                    throw new FormatException("Invalid bencoded string length.");

                digitCount++;
                if (digitCount > MaxLengthDigits)
                    throw new FormatException("Invalid bencoded string length.");

                int digit = preByte - (byte)'0';
                // Reject leading zeros ("01:a"); only a single "0" length is valid.
                if ((digitCount > 1) && (stringLength == 0))
                    throw new FormatException("Invalid bencoded string length.");

                if (stringLength > ((int.MaxValue - digit) / 10))
                    throw new FormatException("Invalid bencoded string length.");

                stringLength = (stringLength * 10) + digit;

                int next = s.ReadByte();
                if (next < 0)
                    throw new EndOfStreamException();

                preByte = (byte)next;
            }

            if (digitCount == 0)
                throw new FormatException("Invalid bencoded string length.");

            if (stringLength > MaxStringLength)
                throw new FormatException("Bencoded string length exceeds the allowed maximum.");

            if (s.CanSeek && (stringLength > (s.Length - s.Position)))
                throw new EndOfStreamException();

            // Grow only as bytes arrive so a large declared length cannot pin MaxStringLength on a stall.
            using (MemoryStream copy = new MemoryStream(Math.Min(stringLength, 8192)))
            {
                byte[] chunk = new byte[Math.Min(8192, Math.Max(stringLength, 1))];
                int remaining = stringLength;

                while (remaining > 0)
                {
                    int toRead = Math.Min(chunk.Length, remaining);
                    int bytesRead = s.Read(chunk, 0, toRead);
                    if (bytesRead < 1)
                        throw new EndOfStreamException();

                    copy.Write(chunk, 0, bytesRead);
                    remaining -= bytesRead;
                }

                return copy.ToArray();
            }
        }

        private static void EncodeList(List<Bencoding> list, Stream s)
        {
            s.WriteByte(108); //l

            foreach (Bencoding item in list)
                item.Encode(s);

            s.WriteByte(101); //e
        }

        private static List<Bencoding> DecodeList(Stream s, int depth, ref int nodes)
        {
            List<Bencoding> list = new List<Bencoding>();

            while (true)
            {
                if (EndWhenCollectionIsFull(s, list.Count))
                    break;

                Bencoding b = Decode(s, depth, ref nodes);

                if (b == null)
                    break;

                list.Add(b);
            }

            return list;
        }

        private static void EncodeDictionary(Dictionary<string, Bencoding> dict, Stream s)
        {
            s.WriteByte(100); //d

            List<string> keys = new List<string>(dict.Keys);
            keys.Sort(StringComparer.Ordinal);

            foreach (string key in keys)
            {
                EncodeString(Encoding.Latin1.GetBytes(key), s);
                dict[key].Encode(s);
            }

            s.WriteByte(101); //e
        }

        private static Dictionary<string, Bencoding> DecodeDictionary(Stream s, int depth, ref int nodes)
        {
            Dictionary<string, Bencoding> dict = new Dictionary<string, Bencoding>();

            while (true)
            {
                if (EndWhenCollectionIsFull(s, dict.Count))
                    break;

                Bencoding b = Decode(s, depth, ref nodes);

                if (b == null)
                    break;

                if (b.Type != BencodingType.String)
                    throw new FormatException("Invalid bencoded dictionary format.");

                Bencoding value = Decode(s, depth, ref nodes);
                if (value is null)
                    throw new FormatException("Invalid bencoded dictionary format.");

                if (!dict.TryAdd(b.ValueString, value))
                    throw new FormatException("Invalid bencoded dictionary format.");
            }

            return dict;
        }

        static bool EndWhenCollectionIsFull(Stream s, int count)
        {
            if (count < MaxCollectionItems)
                return false;

            int end = s.ReadByte();
            if (end < 0)
                throw new EndOfStreamException();

            if (end != 'e')
                throw new FormatException("Bencoded collection exceeds the allowed maximum.");

            return true;
        }

        public static Bencoding Decode(Stream s)
        {
            int nodes = 0;
            return Decode(s, 0, ref nodes);
        }

        static Bencoding Decode(Stream s, int depth, ref int nodes)
        {
            if (depth > MaxNestingDepth)
                throw new FormatException("Bencoded nesting depth exceeds the allowed maximum.");

            nodes++;
            if (nodes > MaxTotalNodes)
                throw new FormatException("Bencoded node count exceeds the allowed maximum.");

            int b = s.ReadByte();

            switch (b)
            {
                case -1:
                    throw new EndOfStreamException();

                case 105: //i = integer
                    return new Bencoding(BencodingType.Integer, DecodeInteger(s));

                case 108: //l = list
                    return new Bencoding(BencodingType.List, DecodeList(s, depth + 1, ref nodes));

                case 100: //d = dictionary
                    return new Bencoding(BencodingType.Dictionary, DecodeDictionary(s, depth + 1, ref nodes));

                case 101: //e = end
                    return null;

                default: //string
                    return new Bencoding(BencodingType.String, DecodeString(s, Convert.ToByte(b)));
            }
        }

        public static Bencoding Decode(byte[] data)
        {
            using (MemoryStream mS = new MemoryStream(data))
            {
                return Decode(mS);
            }
        }

        #endregion

        #region public

        public void Encode(Stream stream)
        {
            switch (_type)
            {
                case BencodingType.Integer:
                    EncodeInteger((long)_value, stream);
                    break;

                case BencodingType.String:
                    if (_value.GetType().Equals(typeof(string)))
                        EncodeString(Encoding.Latin1.GetBytes(_value as string), stream);
                    else
                        EncodeString((_value as byte[]), stream);
                    break;

                case BencodingType.List:
                    EncodeList((_value as List<Bencoding>), stream);
                    break;

                case BencodingType.Dictionary:
                    EncodeDictionary((_value as Dictionary<string, Bencoding>), stream);
                    break;

                default:
                    throw new InvalidOperationException("Invalid bencoded value type.");
            }
        }

        #endregion

        #region properties

        public BencodingType Type
        {
            get { return _type; }
        }

        public object Value
        {
            get { return _value; }
        }

        public string ValueString
        {
            get { return Encoding.Latin1.GetString(_value as byte[]); }
        }

        public long ValueInteger
        {
            get { return (long)_value; }
        }

        public List<Bencoding> ValueList
        {
            get { return (_value as List<Bencoding>); }
        }

        public Dictionary<string, Bencoding> ValueDictionary
        {
            get { return (_value as Dictionary<string, Bencoding>); }
        }

        #endregion
    }
}
