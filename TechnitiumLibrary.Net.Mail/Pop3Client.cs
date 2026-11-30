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
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace TechnitiumLibrary.Net.Mail
{
    public class Pop3Client : IDisposable
    {
        #region variables

        private static readonly char[] spaceSeparator = new char[] { ' ' };

        internal const int DefaultTimeoutMilliseconds = 30000;

        // Socket timeouts only bound a single read; these bound the whole phase so a server that trickles bytes cannot hold a caller indefinitely.
        internal const int DefaultConnectTimeoutMilliseconds = 30000; // TCP connect
        internal const int DefaultConnectDeadlineMilliseconds = 60000; // TCP connect + TLS handshake + greeting + login
        internal const int DefaultCommandDeadlineMilliseconds = 300000; // one command and its complete response
        internal const int DefaultQuitDeadlineMilliseconds = 5000; // best-effort QUIT and its reply when closing the session

        internal int ConnectTimeoutMilliseconds = DefaultConnectTimeoutMilliseconds;
        internal int ConnectDeadlineMilliseconds = DefaultConnectDeadlineMilliseconds;
        internal int CommandDeadlineMilliseconds = DefaultCommandDeadlineMilliseconds;
        internal int QuitDeadlineMilliseconds = DefaultQuitDeadlineMilliseconds;

        // Test seam only (internal; visible to the test assembly through InternalsVisibleTo): lets a loopback test server exercise the APOP exchange without TLS.
        internal bool AllowApopWithoutTlsForTests;

        internal const int MaxLineLength = 64 * 1024;
        internal const int MaxMessageLength = 16 * 1024 * 1024;
        internal const int MaxListEntries = 100000;

        TcpClient? _sock;

        readonly string _hostname;
        readonly int _port;
        readonly string? _username;
        readonly string? _password;
        readonly bool _ssl = false;
        readonly bool _ignoreCertificateErrors = false;
        readonly bool _preferSecureAuth = true;

        StreamWriter? _sW;
        StreamReader? _sR;

        #endregion

        #region constructors

        public Pop3Client(string hostname, int port, string username, string password, bool ssl = false, bool ignoreCertificateErrors = false, bool preferSecureAuth = true)
        {
            _hostname = hostname;
            _port = port;
            _username = username;
            _password = password;
            _ssl = ssl;
            _ignoreCertificateErrors = ignoreCertificateErrors;
            _preferSecureAuth = preferSecureAuth;
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                TrySendQuit();

                if (_sW != null)
                    _sW.Dispose();

                if (_sR != null)
                    _sR.Dispose();

                if (_sock != null)
                    _sock.Dispose();

                _sock = null;
            }

            _disposed = true;
        }

        #endregion

        #region private

        private bool RemoteCertificateValidationCallback(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors sslPolicyErrors)
        {
            return true; //ignore cert errors
        }

        // Best-effort QUIT for Close and Dispose. The reply is read under a short deadline so that an unresponsive or trickling server cannot hold the caller
        // while the session is being torn down; when the deadline passes the socket is closed, which aborts the read.
        private void TrySendQuit()
        {
            TcpClient? sock = _sock;
            StreamWriter? writer = _sW;
            StreamReader? reader = _sR;

            try
            {
                if ((writer != null) && (sock != null) && sock.Connected)
                {
                    using (new OperationDeadline(sock, QuitDeadlineMilliseconds))
                    {
                        writer.WriteLine("QUIT");
                        if (reader != null)
                            ReadPop3Line(reader);
                    }
                }
            }
            catch
            { }
        }

        // Closes the socket when the deadline passes, which aborts any read or write blocked on it.
        private sealed class OperationDeadline : IDisposable
        {
            readonly Timer _timer;
            volatile bool _expired;

            public OperationDeadline(TcpClient sock, int milliseconds)
            {
                _timer = new Timer(delegate (object? state)
                {
                    _expired = true;

                    try
                    {
                        sock.Dispose();
                    }
                    catch
                    { }
                }, null, milliseconds, Timeout.Infinite);
            }

            public bool Expired
            { get { return _expired; } }

            public void Dispose()
            {
                _timer.Dispose();
            }
        }

        private static bool IsDeadlineAbort(Exception ex)
        {
            return (ex is IOException) || (ex is SocketException) || (ex is ObjectDisposedException) || (ex is InvalidOperationException) || (ex is NullReferenceException);
        }

        private T RunCommand<T>(Func<T> command)
        {
            if (_sock is null)
                throw new InvalidOperationException("Not connected.");

            using (OperationDeadline deadline = new OperationDeadline(_sock, CommandDeadlineMilliseconds))
            {
                try
                {
                    return command();
                }
                catch (Exception ex) when (deadline.Expired && IsDeadlineAbort(ex))
                {
                    throw new Pop3Exception("POP3 command did not complete within the allowed time.", ex);
                }
            }
        }

        private void RunCommand(Action command)
        {
            RunCommand<object?>(delegate
            {
                command();
                return null;
            });
        }

        #endregion

        #region public

        public void Connect()
        {
            if (_sock != null)
                throw new Pop3Exception("Pop3Client previous connection was not closed.");

            if (HasPop3LineBreak(_username) || HasPop3LineBreak(_password))
                throw new Pop3Exception("Username or password contains a CR or LF character.");

            EnsureApopAllowed(_preferSecureAuth, _ssl || AllowApopWithoutTlsForTests);

            TcpClient sock = new TcpClient();
            StreamReader reader = null;
            StreamWriter writer = null;
            OperationDeadline deadline = new OperationDeadline(sock, ConnectDeadlineMilliseconds);

            try
            {
                sock.ReceiveTimeout = DefaultTimeoutMilliseconds;
                sock.SendTimeout = DefaultTimeoutMilliseconds;

                using (CancellationTokenSource connectTimeout = new CancellationTokenSource(ConnectTimeoutMilliseconds))
                {
                    try
                    {
                        sock.ConnectAsync(_hostname, _port, connectTimeout.Token).AsTask().GetAwaiter().GetResult();
                    }
                    catch (OperationCanceledException ex) when (connectTimeout.IsCancellationRequested)
                    {
                        throw new Pop3Exception("POP3 connect timed out.", ex);
                    }
                }

                Stream stream;

                if (_ssl)
                {
                    SslStream sslStream;

                    if (_ignoreCertificateErrors)
                        sslStream = new SslStream(sock.GetStream(), false, RemoteCertificateValidationCallback);
                    else
                        sslStream = new SslStream(sock.GetStream(), false);

                    sslStream.AuthenticateAsClient(_hostname);

                    stream = sslStream;
                }
                else
                    stream = sock.GetStream();

                stream.ReadTimeout = DefaultTimeoutMilliseconds;
                stream.WriteTimeout = DefaultTimeoutMilliseconds;

                reader = new StreamReader(stream, Encoding.Latin1, false, 1);
                writer = new StreamWriter(stream, Encoding.Latin1, 1);
                writer.AutoFlush = true;

                string response = ReadPop3Line(reader);
                if (response == null)
                    throw new Pop3Exception("No response from server.");
                EnsurePop3Ok(response);

                if (_preferSecureAuth)
                {
                    string timestamp = ExtractApopTimestamp(response);
                    if (timestamp == null)
                        throw new Pop3Exception("Server greeting did not include an APOP timestamp.");

                    string digest = Convert.ToHexString(MD5.HashData(Encoding.Latin1.GetBytes(timestamp + _password))).ToLowerInvariant();

                    writer.WriteLine("APOP " + _username + " " + digest);
                    response = ReadPop3Line(reader);
                    if (response == null)
                        throw new Pop3Exception("No response from server.");
                    EnsurePop3Ok(response, true);
                }
                else
                {
                    writer.WriteLine("USER " + _username);
                    response = ReadPop3Line(reader);
                    if (response == null)
                        throw new Pop3Exception("No response from server.");
                    EnsurePop3Ok(response, true);

                    writer.WriteLine("PASS " + _password);
                    response = ReadPop3Line(reader);
                    if (response == null)
                        throw new Pop3Exception("No response from server.");
                    EnsurePop3Ok(response, true);
                }

                if (deadline.Expired)
                    throw new Pop3Exception("POP3 connect did not complete within the allowed time.");

                _sock = sock;
                _sR = reader;
                _sW = writer;
            }
            catch (Exception ex)
            {
                try
                {
                    writer?.Dispose();
                }
                catch
                { }

                try
                {
                    reader?.Dispose();
                }
                catch
                { }

                sock.Dispose();

                if (deadline.Expired && IsDeadlineAbort(ex))
                    throw new Pop3Exception("POP3 connect did not complete within the allowed time.", ex);

                throw;
            }
            finally
            {
                deadline.Dispose();
            }
        }

        public void Close()
        {
            if (_sock != null)
            {
                TrySendQuit();

                //release the reader and writer as well as the socket so the buffered streams and their handles do not outlive the closed session
                StreamWriter? writer = _sW;
                StreamReader? reader = _sR;

                _sW = null;
                _sR = null;

                try
                {
                    writer?.Dispose();
                }
                catch
                { }

                try
                {
                    reader?.Dispose();
                }
                catch
                { }

                _sock.Close();
                _sock = null;
            }
        }

        // Sends one command and returns its status line; the caller still holds the command deadline.
        private string SendCommand(string command)
        {
            _sW!.WriteLine(command);
            string? response = ReadPop3Line(_sR!);
            if (response == null)
                throw new Pop3Exception("No response from server.");
            EnsurePop3Ok(response);
            return response;
        }

        public void QUIT()
        {
            RunCommand(delegate
            {
                SendCommand("QUIT");
            });
        }

        public Pop3Stats STAT()
        {
            return RunCommand(delegate
            {
                string response = SendCommand("STAT");

                if (!TryParseStatResponse(response, out int totalMessages, out long totalSize))
                    throw new Pop3Exception("Invalid STAT response.");

                return new Pop3Stats() { TotalMessages = totalMessages, TotalSize = totalSize > int.MaxValue ? int.MaxValue : (int)totalSize };
            });
        }

        public Pop3MessageInfo[] LIST()
        {
            return RunCommand(delegate
            {
                SendCommand("LIST");
                return ReadPop3List(_sR!, MaxListEntries);
            });
        }

        public byte[] RETR(int messageNumber)
        {
            return RunCommand(delegate
            {
                SendCommand("RETR " + messageNumber);
                return ReadPop3MessageBody(_sR!, MaxMessageLength);
            });
        }

        public byte[] TOP(int messageNumber, int lines)
        {
            return RunCommand(delegate
            {
                SendCommand("TOP " + messageNumber + " " + lines);
                return ReadPop3MessageBody(_sR!, MaxMessageLength);
            });
        }

        public void DELE(int messageNumber)
        {
            RunCommand(delegate
            {
                SendCommand("DELE " + messageNumber);
            });
        }

        public void NOOP()
        {
            RunCommand(delegate
            {
                SendCommand("NOOP");
            });
        }

        public void RSET()
        {
            RunCommand(delegate
            {
                SendCommand("RSET");
            });
        }

        // APOP answers a server-chosen challenge with MD5(challenge + password). Without TLS the digest can be captured or elicited by an
        // active attacker and attacked offline, so APOP is only used inside TLS. A cleartext connection must opt out of preferSecureAuth,
        // which makes the caller choose USER/PASS over cleartext explicitly instead of getting it by default.
        internal static void EnsureApopAllowed(bool preferSecureAuth, bool ssl)
        {
            if (preferSecureAuth && !ssl)
                throw new Pop3Exception("APOP authentication is refused over a cleartext connection. Enable ssl, or set preferSecureAuth to false to accept cleartext USER/PASS authentication.");
        }

        static bool HasPop3LineBreak(string value)
        {
            return (value != null) && (value.IndexOfAny(new char[] { '\r', '\n' }) >= 0);
        }

        internal static Pop3MessageInfo[] ReadPop3List(TextReader reader, int maxEntries)
        {
            if (reader == null)
                throw new ArgumentNullException(nameof(reader));

            if (maxEntries < 1)
                throw new ArgumentOutOfRangeException(nameof(maxEntries));

            List<Pop3MessageInfo> info = new List<Pop3MessageInfo>();

            while (true)
            {
                string tmp = ReadPop3Line(reader);
                if (tmp == null)
                    throw new EndOfStreamException();
                if (tmp == ".")
                    break;

                if (info.Count >= maxEntries)
                    throw new Pop3Exception("POP3 list exceeds the allowed maximum.");

                if (!TryParseListEntry(tmp, out int messageNumber, out long messageSize))
                    throw new Pop3Exception("Invalid LIST response entry.");

                info.Add(new Pop3MessageInfo() { MessageNumber = messageNumber, MessageSize = messageSize > int.MaxValue ? int.MaxValue : (int)messageSize });
            }

            return info.ToArray();
        }

        internal static bool TryParseStatResponse(string response, out int totalMessages, out long totalSize)
        {
            totalMessages = 0;
            totalSize = 0;

            if (!IsPop3Ok(response) || (response.Length < 4))
                return false;

            string payload = (response.Length == 3) ? string.Empty : response.Substring(4).Trim();
            string[] parts = payload.Split(spaceSeparator, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
                return false;

            if (!int.TryParse(parts[0], out totalMessages) || (totalMessages < 0))
                return false;

            if (!long.TryParse(parts[1], out totalSize) || (totalSize < 0))
                return false;

            return true;
        }

        internal static bool TryParseListEntry(string line, out int messageNumber, out long messageSize)
        {
            messageNumber = 0;
            messageSize = 0;

            if (string.IsNullOrWhiteSpace(line))
                return false;

            string[] parts = line.Split(spaceSeparator, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
                return false;

            if (!int.TryParse(parts[0], out messageNumber) || (messageNumber < 1))
                return false;

            if (!long.TryParse(parts[1], out messageSize) || (messageSize < 0))
                return false;

            return true;
        }

        internal static byte[] ReadPop3MessageBody(TextReader reader, int maxLength)
        {
            if (reader == null)
                throw new ArgumentNullException(nameof(reader));

            if (maxLength < 1)
                throw new ArgumentOutOfRangeException(nameof(maxLength));

            using (MemoryStream mS = new MemoryStream())
            {
                while (true)
                {
                    string tmp = ReadPop3Line(reader);
                    if (tmp == null)
                        throw new EndOfStreamException();
                    if (tmp == ".")
                        break;

                    if (tmp.StartsWith('.'))
                        tmp = tmp.Substring(1);

                    byte[] tmp2 = Encoding.Latin1.GetBytes(tmp);
                    if (mS.Length + tmp2.Length + 2 > maxLength)
                        throw new Pop3Exception("POP3 message exceeds the allowed maximum.");

                    mS.Write(tmp2, 0, tmp2.Length);
                    mS.WriteByte(0x0d);
                    mS.WriteByte(0x0a);
                }

                return mS.ToArray();
            }
        }

        // StreamReader.ReadLine has no length cap; a malicious server could grow memory without bound.
        internal static string? ReadPop3Line(TextReader reader)
        {
            StringBuilder line = new StringBuilder();
            bool sawCarriageReturn = false;

            while (true)
            {
                int next = reader.Read();
                if (next < 0)
                {
                    if (line.Length == 0)
                        return null;

                    return line.ToString();
                }

                char value = (char)next;

                if (sawCarriageReturn)
                {
                    if (value == '\n')
                        return line.ToString();

                    if (line.Length >= MaxLineLength)
                        throw new Pop3Exception("POP3 line exceeds the allowed maximum.");

                    line.Append('\r');
                    sawCarriageReturn = false;
                }

                if (value == '\r')
                {
                    sawCarriageReturn = true;
                    continue;
                }

                if (value == '\n')
                    return line.ToString();

                if (line.Length >= MaxLineLength)
                    throw new Pop3Exception("POP3 line exceeds the allowed maximum.");

                line.Append(value);
            }
        }

        internal static string ExtractApopTimestamp(string banner)
        {
            if (string.IsNullOrEmpty(banner))
                return null;

            int start = banner.IndexOf('<');
            if (start < 0)
                return null;

            int end = banner.IndexOf('>', start + 1);
            if (end < 0)
                return null;

            string timestamp = banner.Substring(start, end - start + 1);
            return IsValidApopTimestamp(timestamp) ? timestamp : null;
        }

        // RFC 1939: msg-id = "<" addr-spec ">"; keep it free of whitespace and control bytes.
        internal static bool IsValidApopTimestamp(string timestamp)
        {
            if ((timestamp is null) || (timestamp.Length < 3) || (timestamp[0] != '<') || (timestamp[timestamp.Length - 1] != '>'))
                return false;

            bool sawAt = false;
            for (int i = 1; i < timestamp.Length - 1; i++)
            {
                char c = timestamp[i];
                if ((c <= 0x20) || (c == '<') || (c == '>') || (c > 0x7E))
                    return false;

                if (c == '@')
                    sawAt = true;
            }

            return sawAt;
        }

        internal static bool IsPop3Ok(string response)
        {
            return (response != null) && response.StartsWith("+OK", StringComparison.Ordinal) && ((response.Length == 3) || (response[3] == ' '));
        }

        internal static bool IsPop3Error(string response)
        {
            return (response != null) && response.StartsWith("-ERR", StringComparison.Ordinal) && ((response.Length == 4) || (response[4] == ' '));
        }

        static void EnsurePop3Ok(string response, bool invalidCredentials = false)
        {
            if (IsPop3Ok(response))
                return;

            string message;

            if (IsPop3Error(response))
                message = "Server returned: " + Pop3ErrorText(response);
            else
                message = "Server returned an unexpected response.";

            if (invalidCredentials)
                throw new Pop3InvalidUsernamePasswordException(message);

            throw new Pop3Exception(message);
        }

        internal const int MaxServerTextLength = 256;

        // The text after -ERR is server-controlled: truncate it and replace control characters (CR/LF/ESC/NUL...) so it cannot forge log lines or
        // terminal output when the exception message is shown, the same way as TrackerClient.FormatTrackerFailureReason.
        internal static string FormatServerText(string text)
        {
            if (string.IsNullOrEmpty(text))
                return "";

            if (text.Length > MaxServerTextLength)
                text = text.Substring(0, MaxServerTextLength);

            char[] buffer = text.ToCharArray();
            for (int i = 0; i < buffer.Length; i++)
            {
                if ((buffer[i] < 0x20) || (buffer[i] == 0x7F))
                    buffer[i] = ' ';
            }

            return new string(buffer);
        }

        static string Pop3ErrorText(string response)
        {
            if ((response.Length > 5) && (response[4] == ' '))
                return FormatServerText(response.Substring(5));

            return "";
        }

        #endregion
    }

    public class Pop3Stats
    {
        public int TotalMessages;
        public int TotalSize;
    }

    public class Pop3MessageInfo
    {
        public int MessageNumber;
        public int MessageSize;
    }

    public class Pop3Exception : Exception
    {
        public Pop3Exception()
            : base()
        { }

        public Pop3Exception(string message)
            : base(message)
        { }

        public Pop3Exception(string message, Exception innerException)
            : base(message, innerException)
        { }
    }

    public class Pop3InvalidUsernamePasswordException : Pop3Exception
    {
        public Pop3InvalidUsernamePasswordException()
            : base()
        { }

        public Pop3InvalidUsernamePasswordException(string message)
            : base(message)
        { }

        public Pop3InvalidUsernamePasswordException(string message, Exception innerException)
            : base(message, innerException)
        { }
    }
}
