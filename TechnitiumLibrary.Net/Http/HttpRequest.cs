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
using System.Collections.Specialized;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Http
{
    public class HttpRequest
    {
        #region variables

        const int BUFFER_SIZE = 8 * 1024;

        private static readonly char[] equalToSeparator = new char[] { '=' };
        private static readonly char[] spaceSeparator = new char[] { ' ' };
        private static readonly char[] questionMarkSeparator = new char[] { '?' };
        private static readonly char[] ampersandSeparator = new char[] { '&' };
        private static readonly char[] colonSeparator = new char[] { ':' };

        string _httpMethod;
        string _requestPath;
        string _requestPathAndQuery;
        string _protocol;
        readonly NameValueCollection _queryString = new NameValueCollection();
        readonly WebHeaderCollection _headers = new WebHeaderCollection();

        Stream _inputStream;

        #endregion

        #region constructor

#pragma warning disable CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.
        private HttpRequest()
        { }
#pragma warning restore CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.

        #endregion

        #region static

        public static async Task<HttpRequest?> ReadRequestAsync(Stream stream, int maxContentLength = -1, CancellationToken cancellationToken = default)
        {
            HttpRequest httpRequest = new HttpRequest();
            HttpBufferedStream readStream = HttpBufferedStream.Get(stream);

            //parse http request headers
            using (MemoryStream headerBuffer = new MemoryStream(1024))
            {
                //read http request header into memory stream
                byte[] buffer = new byte[BUFFER_SIZE];
                int offset = 0;
                int length = 0;
                int headerState = 0;
                bool firstRead = true;

                while (true)
                {
                    length = await readStream.ReadAsync(buffer, cancellationToken);
                    if (length < 1)
                    {
                        if (firstRead)
                            return null; //connection closed gracefully by client

                        throw new EndOfStreamException();
                    }

                    firstRead = false;
                    bool completed = false;

                    for (offset = 0; offset < length; offset++)
                    {
                        if (HttpHeaderBlock.Advance(ref headerState, buffer[offset]))
                        {
                            offset++;
                            completed = true;
                            break; //http request completed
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

                if (!HttpHeaderBlock.TryReadLine(headerBytes, headerCount, ref lineOffset, out string requestLine))
                    throw new InvalidDataException("Invalid HTTP request.");

                string[] requestParts = requestLine.Split(spaceSeparator, 3);

                if (requestParts.Length != 3)
                    throw new InvalidDataException("Invalid HTTP request.");

                httpRequest._httpMethod = requestParts[0];
                httpRequest._requestPathAndQuery = requestParts[1];
                httpRequest._protocol = requestParts[2];

                string[] requestPathAndQueryParts = httpRequest._requestPathAndQuery.Split(questionMarkSeparator, 2);

                httpRequest._requestPath = requestPathAndQueryParts[0];

                string? queryString = null;
                if (requestPathAndQueryParts.Length > 1)
                    queryString = requestPathAndQueryParts[1];

                if (!string.IsNullOrEmpty(queryString))
                {
                    foreach (string item in queryString.Split(ampersandSeparator, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string[] itemParts = item.Split(equalToSeparator, 2);

                        string name = itemParts[0];
                        string? value = null;

                        if (itemParts.Length > 1)
                            value = itemParts[1];

                        httpRequest._queryString.Add(name, value);
                    }
                }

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
                        throw new InvalidDataException("Invalid HTTP request.");

                    try
                    {
                        httpRequest._headers.Add(parts[0], parts[1]);
                    }
                    catch (ArgumentException ex)
                    {
                        throw new InvalidDataException("Invalid HTTP request header.", ex);
                    }
                }

                if (!sawBlankLine)
                    throw new InvalidDataException("Invalid HTTP request.");

                string? strTransferEncoding = httpRequest._headers[HttpRequestHeader.TransferEncoding];
                string strContentLength = httpRequest._headers[HttpRequestHeader.ContentLength];
                // RFC 9112 §6.3: a message with both Transfer-Encoding and Content-Length must be rejected.
                if (!string.IsNullOrEmpty(strTransferEncoding) && !string.IsNullOrEmpty(strContentLength))
                    throw new HttpRequestException("Messages must not include both Transfer-Encoding and Content-Length.");

                if (!string.IsNullOrEmpty(strTransferEncoding))
                {
                    if (!strTransferEncoding.Trim().Equals("chunked", StringComparison.OrdinalIgnoreCase))
                        throw new HttpRequestException("Transfer encoding is not supported: " + strTransferEncoding);

                    httpRequest._inputStream = new HttpChunkedStream(new HttpContentStream(readStream, buffer, offset, length), maxContentLength);
                    return httpRequest;
                }

                if (!string.IsNullOrEmpty(strContentLength))
                {
                    if (!TryParseContentLength(strContentLength, out int contentLength))
                        throw new HttpRequestException("Content-Length is invalid: " + strContentLength);

                    if ((maxContentLength > -1) && (contentLength > maxContentLength))
                        throw new HttpRequestException("Response content length is greater than max content length: " + contentLength);

                    int available = length - offset;
                    if (available > contentLength)
                    {
                        readStream.Unread(buffer, offset + contentLength, available - contentLength);
                        length = offset + contentLength;
                    }

                    httpRequest._inputStream = new HttpContentStream(readStream, buffer, offset, length, contentLength);
                    return httpRequest;
                }

                if (length > offset)
                    readStream.Unread(buffer, offset, length - offset);
            }

            return httpRequest;
        }

        internal static bool TryParseContentLength(string value, out int contentLength)
        {
            contentLength = 0;

            if (string.IsNullOrEmpty(value))
                return false;

            int start = 0;
            int end = value.Length;

            while ((start < end) && ((value[start] == ' ') || (value[start] == '\t')))
                start++;

            while ((end > start) && ((value[end - 1] == ' ') || (value[end - 1] == '\t')))
                end--;

            if (start == end)
                return false;

            long length = 0;

            for (int i = start; i < end; i++)
            {
                char c = value[i];
                if ((c < '0') || (c > '9'))
                    return false;

                length = (length * 10) + (c - '0');
                if (length > int.MaxValue)
                    return false;
            }

            contentLength = (int)length;
            return true;
        }

        #endregion

        #region properties

        public string HttpMethod
        { get { return _httpMethod; } }

        public string RequestPath
        { get { return _requestPath; } }

        public string RequestPathAndQuery
        { get { return _requestPathAndQuery; } }

        public string Protocol
        { get { return _protocol; } }

        public NameValueCollection QueryString
        { get { return _queryString; } }

        public WebHeaderCollection Headers
        { get { return _headers; } }

        public Stream InputStream
        { get { return _inputStream; } }

        #endregion
    }
}
