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
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.IO
{
    public static class StreamExtensions
    {
        public static byte ReadByteValue(this Stream s)
        {
            Span<byte> buffer = stackalloc byte[1];

            if (s.Read(buffer) < 1)
                throw new EndOfStreamException();

            return buffer[0];
        }

        public static async Task<byte> ReadByteValueAsync(this Stream s, CancellationToken cancellationToken = default)
        {
            byte[] buffer = new byte[1];

            if ((await s.ReadAsync(buffer, cancellationToken)) < 1)
                throw new EndOfStreamException();

            return buffer[0];
        }

        public static async Task WriteByteAsync(this Stream s, byte value, CancellationToken cancellationToken = default)
        {
            await s.WriteAsync([value], 0, 1, cancellationToken);
        }

        public static byte[] ReadExactly(this Stream s, int count)
        {
            if (count < 0)
                throw new ArgumentOutOfRangeException(nameof(count));

            byte[] buffer = new byte[count];
            s.ReadExactly(buffer, 0, count);

            return buffer;
        }

        public static async Task<byte[]> ReadExactlyAsync(this Stream s, int count, CancellationToken cancellationToken = default)
        {
            if (count < 0)
                throw new ArgumentOutOfRangeException(nameof(count));

            byte[] buffer = new byte[count];
            await s.ReadExactlyAsync(buffer, 0, count, cancellationToken);

            return buffer;
        }

        public static string ReadShortString(this Stream s)
        {
            return ReadShortString(s, Encoding.UTF8);
        }

        public static string ReadShortString(this Stream s, Encoding encoding)
        {
            int length = s.ReadByteValue();
            Span<byte> buffer = stackalloc byte[length];

            s.ReadExactly(buffer);

            return WithExceptionFallback(encoding).GetString(buffer);
        }

        public static Task<string> ReadShortStringAsync(this Stream s, CancellationToken cancellationToken = default)
        {
            return ReadShortStringAsync(s, Encoding.UTF8, cancellationToken);
        }

        public static async Task<string> ReadShortStringAsync(this Stream s, Encoding encoding, CancellationToken cancellationToken = default)
        {
            return WithExceptionFallback(encoding).GetString(await s.ReadExactlyAsync(await s.ReadByteValueAsync(cancellationToken), cancellationToken));
        }

        public static void WriteShortString(this Stream s, string value)
        {
            WriteShortString(s, value, Encoding.UTF8);
        }

        public static void WriteShortString(this Stream s, string value, Encoding encoding)
        {
            Span<byte> buffer = stackalloc byte[255];

            if (!WithExceptionFallback(encoding).TryGetBytes(value, buffer, out int bytesWritten))
                throw new ArgumentOutOfRangeException(nameof(value), "Parameter 'value' exceeded max length of 255 bytes.");

            s.WriteByte((byte)bytesWritten);
            s.Write(buffer.Slice(0, bytesWritten));
        }

        public static Task WriteShortStringAsync(this Stream s, string value, CancellationToken cancellationToken = default)
        {
            return WriteShortStringAsync(s, value, Encoding.UTF8, cancellationToken);
        }

        public static async Task WriteShortStringAsync(this Stream s, string value, Encoding encoding, CancellationToken cancellationToken = default)
        {
            byte[] buffer = WithExceptionFallback(encoding).GetBytes(value);
            if (buffer.Length > 255)
                throw new ArgumentOutOfRangeException(nameof(value), "Parameter 'value' exceeded max length of 255 bytes.");

            await s.WriteByteAsync((byte)buffer.Length, cancellationToken);
            await s.WriteAsync(buffer, cancellationToken);
        }

        public static DateTime ReadDateTime(this Stream s)
        {
            Span<byte> buffer = stackalloc byte[8];
            s.ReadExactly(buffer);

            return UnixMillisecondsToDateTime(BinaryPrimitives.ReadInt64LittleEndian(buffer));
        }

        public static async Task<DateTime> ReadDateTimeAsync(this Stream s)
        {
            byte[] buffer = new byte[8];
            await s.ReadExactlyAsync(buffer);

            return UnixMillisecondsToDateTime(BinaryPrimitives.ReadInt64LittleEndian(buffer));
        }

        const long MinUnixMilliseconds = -62135596800000L; // 0001-01-01T00:00:00Z
        const long MaxUnixMilliseconds = 253402300799999L; // 9999-12-31T23:59:59.999Z

        static DateTime UnixMillisecondsToDateTime(long value)
        {
            // untrusted stream data: report a malformed value as invalid data, not as a caller argument error
            if ((value < MinUnixMilliseconds) || (value > MaxUnixMilliseconds))
                throw new InvalidDataException("Date/time value is out of the supported range.");

            return DateTime.UnixEpoch.AddMilliseconds(value);
        }

        // DateTime.MaxValue rounds up to one millisecond past MaxUnixMilliseconds, which ReadDateTime rejects; clamp so every DateTime round-trips.
        static long DateTimeToUnixMilliseconds(DateTime date)
        {
            long value = Convert.ToInt64((date.ToUniversalTime() - DateTime.UnixEpoch).TotalMilliseconds);

            return Math.Clamp(value, MinUnixMilliseconds, MaxUnixMilliseconds);
        }

        public static void WriteDateTime(this Stream s, DateTime date)
        {
            long value = DateTimeToUnixMilliseconds(date);

            Span<byte> buffer = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(buffer, value);

            s.Write(buffer);
        }

        public static async Task WriteDateTimeAsync(this Stream s, DateTime date)
        {
            long value = DateTimeToUnixMilliseconds(date);

            byte[] buffer = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(buffer, value);

            await s.WriteAsync(buffer);
        }

        public static void CopyTo(this Stream s, Stream destination, int bufferSize, int length)
        {
            if (length < 1)
                return;

            if (bufferSize < 1)
                throw new ArgumentOutOfRangeException(nameof(bufferSize));

            if (length < bufferSize)
                bufferSize = length;

            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                int bytesRead;

                while (length > 0)
                {
                    if (length < bufferSize)
                        bufferSize = length;

                    bytesRead = s.Read(buffer, 0, bufferSize);
                    if (bytesRead < 1)
                        throw new EndOfStreamException();

                    destination.Write(buffer, 0, bytesRead);
                    length -= bytesRead;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        public static async Task CopyToAsync(this Stream s, Stream destination, int bufferSize, int length, CancellationToken cancellationToken = default)
        {
            if (length < 1)
                return;

            if (bufferSize < 1)
                throw new ArgumentOutOfRangeException(nameof(bufferSize));

            if (length < bufferSize)
                bufferSize = length;

            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                int bytesRead;

                while (length > 0)
                {
                    if (length < bufferSize)
                        bufferSize = length;

                    bytesRead = await s.ReadAsync(buffer.AsMemory(0, bufferSize), cancellationToken);
                    if (bytesRead < 1)
                        throw new EndOfStreamException();

                    await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);
                    length -= bytesRead;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        public static async Task CopyToAsync(this Stream s, Stream destination, TimeSpan idleTimeout, CancellationToken cancellationToken = default)
        {
            const int BUFFER_SIZE = 64 * 1024;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(BUFFER_SIZE);
            try
            {
                int bytesRead;

                while (true)
                {
                    // Held so a timeout or caller cancellation can finish this read before the buffer is returned.
                    Task<int>? readTask = null;

                    try
                    {
                        bytesRead = await TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                        {
                            Task<int> started = s.ReadAsync(buffer, 0, BUFFER_SIZE, cancellationToken1);
                            readTask = started;
                            return started;
                        }, TaskExtensions.ToTimeoutMilliseconds(idleTimeout), cancellationToken);
                    }
                    catch (TimeoutException)
                    {
                        await AwaitAbandonedReadAsync(readTask);
                        throw;
                    }
                    catch (OperationCanceledException)
                    {
                        await AwaitAbandonedReadAsync(readTask);
                        throw;
                    }

                    if (bytesRead < 1)
                        break; //end of stream

                    await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }

        static async Task AwaitAbandonedReadAsync(Task<int>? readTask)
        {
            if (readTask is null)
                return;

            try
            {
                await readTask;
            }
            catch (OperationCanceledException)
            { }
        }

        static Encoding WithExceptionFallback(Encoding encoding)
        {
            if ((encoding.EncoderFallback is EncoderExceptionFallback) && (encoding.DecoderFallback is DecoderExceptionFallback))
                return encoding;

            Encoding strict = (Encoding)encoding.Clone();
            strict.EncoderFallback = EncoderFallback.ExceptionFallback;
            strict.DecoderFallback = DecoderFallback.ExceptionFallback;
            return strict;
        }
    }
}
