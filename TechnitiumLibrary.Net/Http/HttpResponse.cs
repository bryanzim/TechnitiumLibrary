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
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Http
{
    public class HttpResponse
    {
        #region variables

        const int BUFFER_SIZE = 8 * 1024;

        private static readonly char[] spaceSeparator = new char[] { ' ' };
        private static readonly char[] colonSeparator = new char[] { ':' };

        string _protocol;
        int _statusCode;
        string _statusMessage;

        readonly WebHeaderCollection _headers = new WebHeaderCollection();

        Stream _outputStream;

        #endregion

        #region constructor

#pragma warning disable CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.
        private HttpResponse()
        { }
#pragma warning restore CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.

        #endregion

        #region static

        public static async Task<HttpResponse> ReadResponseAsync(Stream stream, CancellationToken cancellationToken = default)
        {
            HttpResponse httpResponse = new HttpResponse();
            HttpBufferedStream readStream = HttpBufferedStream.Get(stream);

            //parse http request headers
            using (MemoryStream headerBuffer = new MemoryStream(1024))
            {
                //read http request header into memory stream
                byte[] buffer = new byte[BUFFER_SIZE];
                int offset = 0;
                int length = 0;
                int headerState = 0;

                while (true)
                {
                    length = await readStream.ReadAsync(buffer, cancellationToken);
                    if (length < 1)
                        throw new EndOfStreamException();

                    bool completed = false;

                    for (offset = 0; offset < length; offset++)
                    {
                        if (HttpHeaderBlock.Advance(ref headerState, buffer[offset]))
                        {
                            offset++;
                            completed = true;
                            break; //http response completed
                        }
                    }

                    headerBuffer.Write(buffer, 0, offset);
                    HttpHeaderBlock.EnsureFits((int)headerBuffer.Length);

                    if (completed)
                        break;
                }

                //parse http header data from memory stream
                byte[] headerBytes = headerBuffer.GetBuffer();
                int headerCount = (int)headerBuffer.Length;
                int lineOffset = 0;

                if (!HttpHeaderBlock.TryReadLine(headerBytes, headerCount, ref lineOffset, out string statusLine))
                    throw new InvalidDataException("Invalid HTTP response.");

                string[] requestParts = statusLine.Split(spaceSeparator, 3);

                if (requestParts.Length != 3)
                    throw new InvalidDataException("Invalid HTTP response.");

                httpResponse._protocol = requestParts[0];
                // RFC 9112 §4: status-code = 3DIGIT (no signs, whitespace, or leading zeros beyond three digits).
                if ((requestParts[1].Length != 3) || !int.TryParse(requestParts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int statusCode) || (statusCode < 100) || (statusCode > 599))
                    throw new InvalidDataException("Invalid HTTP response status code.");

                httpResponse._statusCode = statusCode;
                httpResponse._statusMessage = requestParts[2];

                bool sawBlankLine = false;

                while (HttpHeaderBlock.TryReadLine(headerBytes, headerCount, ref lineOffset, out string line))
                {
                    if (line.Length == 0)
                    {
                        sawBlankLine = true;
                        break;
                    }

                    string[] parts = line.Split(colonSeparator, 2);
                    if (parts.Length != 2)
                        throw new InvalidDataException("Invalid HTTP response.");

                    try
                    {
                        httpResponse._headers.Add(parts[0], parts[1]);
                    }
                    catch (ArgumentException ex)
                    {
                        throw new InvalidDataException("Invalid HTTP response header.", ex);
                    }
                }

                if (!sawBlankLine)
                    throw new InvalidDataException("Invalid HTTP response.");

                // 1xx, 204, and 304 never carry a body. Length headers must not consume the next message.
                bool hasBody = (httpResponse._statusCode >= 200) && (httpResponse._statusCode != 204) && (httpResponse._statusCode != 304);
                if (!hasBody)
                {
                    if (length > offset)
                        readStream.Unread(buffer, offset, length - offset);

                    return httpResponse;
                }

                string? strTransferEncoding = httpResponse._headers[HttpRequestHeader.TransferEncoding];
                string strContentLength = httpResponse._headers[HttpRequestHeader.ContentLength];
                if (!string.IsNullOrEmpty(strTransferEncoding) && !string.IsNullOrEmpty(strContentLength))
                    throw new HttpRequestException("Messages must not include both Transfer-Encoding and Content-Length.");

                if (!string.IsNullOrEmpty(strTransferEncoding))
                {
                    if (!strTransferEncoding.Trim().Equals("chunked", StringComparison.OrdinalIgnoreCase))
                        throw new HttpRequestException("Transfer encoding is not supported: " + strTransferEncoding);

                    httpResponse._outputStream = new HttpChunkedStream(new HttpContentStream(readStream, buffer, offset, length));
                    return httpResponse;
                }

                if (!string.IsNullOrEmpty(strContentLength))
                {
                    if (!HttpRequest.TryParseContentLength(strContentLength, out int contentLength))
                        throw new HttpRequestException("Content-Length is invalid: " + strContentLength);

                    int available = length - offset;
                    if (available > contentLength)
                    {
                        readStream.Unread(buffer, offset + contentLength, available - contentLength);
                        length = offset + contentLength;
                    }

                    httpResponse._outputStream = new HttpContentStream(readStream, buffer, offset, length, contentLength);
                    return httpResponse;
                }

                httpResponse._outputStream = new HttpContentStream(readStream, buffer, offset, length);
            }

            return httpResponse;
        }

        #endregion

        #region properties

        public string Protocol
        { get { return _protocol; } }

        public int StatusCode
        { get { return _statusCode; } }

        public string StatusMessage
        { get { return _statusMessage; } }

        public WebHeaderCollection Headers
        { get { return _headers; } }

        public Stream OutputStream
        { get { return _outputStream; } }

        #endregion
    }
}
