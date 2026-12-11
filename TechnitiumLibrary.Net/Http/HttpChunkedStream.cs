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
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Net.Http
{
    class HttpChunkedStream : Stream
    {
        #region variables

        const int MaxChunkExtensionLength = 4 * 1024;
        const int MaxTrailerLength = 64 * 1024;

        readonly HttpContentStream _baseStream;
        readonly int _maxContentLength;

        int _chunkRemaining;
        bool _finished;
        int _payloadBytesRead;

        #endregion

        #region constructor

        public HttpChunkedStream(HttpContentStream baseStream, int maxContentLength = -1)
        {
            _baseStream = baseStream;
            _maxContentLength = maxContentLength;
        }

        #endregion

        #region stream support

        public override bool CanRead
        { get { return _baseStream.CanRead; } }

        public override bool CanSeek
        { get { return false; } }

        public override bool CanWrite
        { get { return false; } }

        public override long Length
        { get { throw new NotSupportedException(); } }

        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }

        public override void Flush()
        {
            throw new NotSupportedException();
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            throw new NotSupportedException();
        }

        public override void SetLength(long value)
        {
            throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if ((count < 1) || _finished)
                return 0;

            if (_chunkRemaining == 0)
            {
                int chunkLength = ReadChunkLength();

                if (chunkLength == 0)
                {
                    ReadTrailers();
                    _baseStream.ReturnUnused();
                    _finished = true;
                    return 0;
                }

                EnsureChunkFits(chunkLength);
                _chunkRemaining = chunkLength;
            }

            int toRead = count < _chunkRemaining ? count : _chunkRemaining;
            int bytesRead = _baseStream.Read(buffer, offset, toRead);
            if (bytesRead < 1)
                throw new EndOfStreamException();

            _chunkRemaining -= bytesRead;
            _payloadBytesRead += bytesRead;

            if (_chunkRemaining == 0)
                ReadChunkDelimiter();

            return bytesRead;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if ((count < 1) || _finished)
                return 0;

            if (_chunkRemaining == 0)
            {
                int chunkLength = await ReadChunkLengthAsync(cancellationToken);

                if (chunkLength == 0)
                {
                    await ReadTrailersAsync(cancellationToken);
                    _baseStream.ReturnUnused();
                    _finished = true;
                    return 0;
                }

                EnsureChunkFits(chunkLength);
                _chunkRemaining = chunkLength;
            }

            int toRead = count < _chunkRemaining ? count : _chunkRemaining;
            int bytesRead = await _baseStream.ReadAsync(buffer, offset, toRead, cancellationToken);
            if (bytesRead < 1)
                throw new EndOfStreamException();

            _chunkRemaining -= bytesRead;
            _payloadBytesRead += bytesRead;

            if (_chunkRemaining == 0)
                await ReadChunkDelimiterAsync(cancellationToken);

            return bytesRead;
        }

        void EnsureChunkFits(int chunkLength)
        {
            long payloadLength = (long)_payloadBytesRead + chunkLength;
            if ((_maxContentLength > -1) && (payloadLength > _maxContentLength))
                throw new HttpRequestException("Response content size is greater than max content length: " + payloadLength);
        }

        void ReadChunkDelimiter()
        {
            byte[] crlf = new byte[2];
            int read = 0;

            while (read < crlf.Length)
            {
                int bytesRead = _baseStream.Read(crlf, read, crlf.Length - read);
                if (bytesRead < 1)
                    throw new EndOfStreamException();

                read += bytesRead;
            }

            if ((crlf[0] != (byte)'\r') || (crlf[1] != (byte)'\n'))
                throw new HttpRequestException("Chunk is not terminated by CRLF.");
        }

        async Task ReadChunkDelimiterAsync(CancellationToken cancellationToken)
        {
            byte[] crlf = new byte[2];
            int read = 0;

            while (read < crlf.Length)
            {
                int bytesRead = await _baseStream.ReadAsync(crlf, read, crlf.Length - read, cancellationToken);
                if (bytesRead < 1)
                    throw new EndOfStreamException();

                read += bytesRead;
            }

            if ((crlf[0] != (byte)'\r') || (crlf[1] != (byte)'\n'))
                throw new HttpRequestException("Chunk is not terminated by CRLF.");
        }

        void ReadTrailers()
        {
            byte[] one = new byte[1];
            int trailerBytes = 0;

            while (true)
            {
                bool hasNonCR = false;
                bool prevWasCR = false;
                int bytesOnLine = 0;

                while (true)
                {
                    if (_baseStream.Read(one, 0, 1) < 1)
                        throw new EndOfStreamException();

                    EnsureTrailerFits(++trailerBytes);

                    if (one[0] == (byte)'\n')
                    {
                        if (!prevWasCR)
                            throw new HttpRequestException("Trailer line is not terminated by CRLF.");

                        if (!hasNonCR && (bytesOnLine == 1))
                            return;

                        break;
                    }

                    bytesOnLine++;

                    if (one[0] == (byte)'\r')
                    {
                        if (prevWasCR)
                            hasNonCR = true;

                        prevWasCR = true;
                    }
                    else
                    {
                        hasNonCR = true;
                        prevWasCR = false;
                    }
                }
            }
        }

        async Task ReadTrailersAsync(CancellationToken cancellationToken)
        {
            byte[] one = new byte[1];
            int trailerBytes = 0;

            while (true)
            {
                bool hasNonCR = false;
                bool prevWasCR = false;
                int bytesOnLine = 0;

                while (true)
                {
                    if (await _baseStream.ReadAsync(one, 0, 1, cancellationToken) < 1)
                        throw new EndOfStreamException();

                    EnsureTrailerFits(++trailerBytes);

                    if (one[0] == (byte)'\n')
                    {
                        if (!prevWasCR)
                            throw new HttpRequestException("Trailer line is not terminated by CRLF.");

                        if (!hasNonCR && (bytesOnLine == 1))
                            return;

                        break;
                    }

                    bytesOnLine++;

                    if (one[0] == (byte)'\r')
                    {
                        if (prevWasCR)
                            hasNonCR = true;

                        prevWasCR = true;
                    }
                    else
                    {
                        hasNonCR = true;
                        prevWasCR = false;
                    }
                }
            }
        }

        static void EnsureTrailerFits(int length)
        {
            if (length > MaxTrailerLength)
                throw new HttpRequestException("Chunk trailers exceed the allowed maximum.");
        }

        int ReadChunkLength()
        {
            byte[] one = new byte[1];
            return ParseChunkLength(delegate ()
            {
                if (_baseStream.Read(one, 0, 1) < 1)
                    throw new EndOfStreamException();

                return one[0];
            });
        }

        async Task<int> ReadChunkLengthAsync(CancellationToken cancellationToken)
        {
            byte[] hex = new byte[16];
            int hexLength = 0;
            bool extension = false;
            bool sizeEnded = false;
            bool carriageReturn = false;
            int extensionLength = 0;
            byte[] one = new byte[1];

            while (true)
            {
                if (await _baseStream.ReadAsync(one, 0, 1, cancellationToken) < 1)
                    throw new EndOfStreamException();

                if (AcceptChunkSizeByte(one[0], hex, ref hexLength, ref extension, ref sizeEnded, ref carriageReturn, ref extensionLength))
                    break;
            }

            return FinishChunkLength(hex, hexLength);
        }

        int ParseChunkLength(Func<byte> readByte)
        {
            byte[] hex = new byte[16];
            int hexLength = 0;
            bool extension = false;
            bool sizeEnded = false;
            bool carriageReturn = false;
            int extensionLength = 0;

            while (true)
            {
                if (AcceptChunkSizeByte(readByte(), hex, ref hexLength, ref extension, ref sizeEnded, ref carriageReturn, ref extensionLength))
                    break;
            }

            return FinishChunkLength(hex, hexLength);
        }

        // RFC 9112: chunk-ext = *( BWS ";" … ); SP/HTAB alone after the size is BWS, not a freeform extension.
        internal static bool AcceptChunkSizeByte(byte value, byte[] hex, ref int hexLength, ref bool extension, ref bool sizeEnded, ref bool carriageReturn, ref int extensionLength)
        {
            switch (value)
            {
                case 10: //LF
                    if (!carriageReturn)
                        throw new HttpRequestException("Chunk size line is not terminated by CRLF.");

                    return true;

                case 13: //CR
                    if (carriageReturn)
                        throw new HttpRequestException("Chunk size line is not terminated.");

                    carriageReturn = true;
                    return false;

                case (byte)';':
                    if (carriageReturn)
                        throw new HttpRequestException("Chunk size line is not terminated.");

                    sizeEnded = true;
                    extension = true;
                    EnsureChunkExtensionFits(++extensionLength);
                    return false;

                case (byte)' ':
                case (byte)'\t':
                    if (carriageReturn)
                        throw new HttpRequestException("Chunk size line is not terminated.");

                    // BWS after chunk-size, or BWS inside an extension.
                    sizeEnded = true;
                    if (extension)
                        EnsureChunkExtensionFits(++extensionLength);

                    return false;

                default:
                    if (carriageReturn)
                        throw new HttpRequestException("Chunk size line is not terminated.");

                    if (extension)
                    {
                        EnsureChunkExtensionFits(++extensionLength);
                        return false;
                    }

                    if (sizeEnded)
                        throw new HttpRequestException("Chunk extension must begin with ';'.");

                    if (hexLength == hex.Length)
                        throw new HttpRequestException("Chunk size is too long.");

                    if (!IsHex(value))
                        throw new HttpRequestException("Chunk size is not hexadecimal.");

                    hex[hexLength++] = value;
                    return false;
            }
        }

        static void EnsureChunkExtensionFits(int length)
        {
            if (length > MaxChunkExtensionLength)
                throw new HttpRequestException("Chunk extension exceeds the allowed maximum.");
        }

        static int FinishChunkLength(byte[] hex, int hexLength)
        {
            if (hexLength == 0)
                throw new HttpRequestException("Chunk size is missing.");

            if (!long.TryParse(Encoding.ASCII.GetString(hex, 0, hexLength), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long chunkLength) || (chunkLength < 0) || (chunkLength > int.MaxValue))
                throw new HttpRequestException("Chunk size is invalid.");

            return (int)chunkLength;
        }

        static bool IsHex(byte value)
        {
            return ((value >= (byte)'0') && (value <= (byte)'9')) || ((value >= (byte)'a') && (value <= (byte)'f')) || ((value >= (byte)'A') && (value <= (byte)'F'));
        }

        #endregion
    }
}
