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
using System.Buffers.Binary;
using System.IO;

namespace TechnitiumLibrary.IO
{
    public static class BinaryReaderExtensions
    {
        const int MaxBufferLength = 16 * 1024 * 1024;

        public static byte[] ReadBuffer(this BinaryReader bR)
        {
            int length = ReadLength(bR);
            EnsureBufferLength(bR.BaseStream, length);
            return bR.BaseStream.ReadExactly(length);
        }

        public static byte[] ReadExactBytes(this BinaryReader bR, int count)
        {
            if (count < 0)
                throw new ArgumentOutOfRangeException(nameof(count));

            if (count == 0)
                return Array.Empty<byte>();

            EnsureBufferLength(bR.BaseStream, count);

            byte[] buffer = bR.ReadBytes(count);
            if (buffer.Length != count)
                throw new EndOfStreamException();

            return buffer;
        }

        public static int ReadLength(this BinaryReader bR)
        {
            int length1 = bR.ReadByte();
            if (length1 > 127)
            {
                int numberLenBytes = length1 & 0x7F;
                if ((numberLenBytes < 1) || (numberLenBytes > 4))
                    throw new IOException("BinaryReaderExtension encoding length not supported.");

                Span<byte> valueBytes = stackalloc byte[4];
                valueBytes.Clear();
                bR.BaseStream.ReadExactly(valueBytes.Slice(4 - numberLenBytes, numberLenBytes));

                int length = BinaryPrimitives.ReadInt32BigEndian(valueBytes);
                if (length < 0)
                    throw new IOException("BinaryReaderExtension encoding length not supported.");

                return length;
            }
            else
            {
                return length1;
            }
        }

        static void EnsureBufferLength(Stream s, int length)
        {
            if (s.CanSeek)
            {
                long remaining = s.Length - s.Position;
                if (length > remaining)
                    throw new EndOfStreamException();
            }
            else if (length > MaxBufferLength)
            {
                throw new IOException("Encoded buffer length exceeds the allowed maximum.");
            }
        }
    }
}
