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

        // A non-seekable stream cannot confirm the remaining length, so a peer-supplied length prefix is only trusted as far as data actually arrives:
        // the buffer grows in steps of at most this size instead of allocating the full (up to 16MB) length up-front.
        const int ChunkLength = 64 * 1024;

        public static byte[] ReadBuffer(this BinaryReader bR)
        {
            int length = ReadLength(bR);
            EnsureBufferLength(bR.BaseStream, length);
            return ReadBounded(bR.BaseStream, length);
        }

        public static byte[] ReadExactBytes(this BinaryReader bR, int count)
        {
            if (count < 0)
                throw new ArgumentOutOfRangeException(nameof(count));

            if (count == 0)
                return Array.Empty<byte>();

            EnsureBufferLength(bR.BaseStream, count);

            return ReadBounded(bR.BaseStream, count);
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

        static byte[] ReadBounded(Stream s, int length)
        {
            if (s.CanSeek || (length <= ChunkLength))
                return s.ReadExactly(length); //remaining length was verified (seekable) or the allocation is already small

            byte[] buffer = new byte[ChunkLength];
            int filled = 0;

            while (filled < length)
            {
                if (filled == buffer.Length)
                    Array.Resize(ref buffer, (int)Math.Min((long)buffer.Length * 2, length)); //grow only after the previous chunk was fully received

                int read = s.Read(buffer, filled, buffer.Length - filled);
                if (read < 1)
                    throw new EndOfStreamException();

                filled += read;
            }

            return buffer;
        }

        static void EnsureBufferLength(Stream s, int length)
        {
            if (s.CanSeek)
            {
                long remaining = s.Length - s.Position;
                if (length > remaining)
                    throw new EndOfStreamException();
            }

            if (length > MaxBufferLength)
                throw new IOException("Encoded buffer length exceeds the allowed maximum.");
        }
    }
}
