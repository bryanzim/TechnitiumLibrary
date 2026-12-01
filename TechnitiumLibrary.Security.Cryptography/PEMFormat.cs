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
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace TechnitiumLibrary.Security.Cryptography
{
    public static class PEMFormat
    {
        const int MaxPemLineLength = 16 * 1024 * 1024;
        const int MaxPemBodyLength = 16 * 1024 * 1024;

        public static RSAParameters ReadRSAPrivateKey(Stream s)
        {
            RSAParameters parameters = DEREncoding.DecodeRSAPrivateKey(ReadPem(s, "RSA PRIVATE KEY"));
            DEREncoding.EnsureRsaModulusSize(parameters.Modulus);
            return parameters;
        }

        public static void WriteRSAPrivateKey(RSAParameters parameters, Stream s)
        {
            byte[] header = Encoding.UTF8.GetBytes("-----BEGIN RSA PRIVATE KEY-----\n");
            byte[] footer = Encoding.UTF8.GetBytes("-----END RSA PRIVATE KEY-----\n");
            byte[] base64data;

            //get base64 encoded DER formatted data
            base64data = Encoding.UTF8.GetBytes(Convert.ToBase64String(DEREncoding.EncodeRSAPrivateKey(parameters)));

            //write PEM format
            s.Write(header, 0, header.Length);

            int offset = 0;
            int bytesRemaining = base64data.Length;
            int count = 64;

            while (bytesRemaining > 0)
            {
                if (bytesRemaining < count)
                    count = bytesRemaining;

                s.Write(base64data, offset, count);
                s.WriteByte(0x0A);

                offset += count;
                bytesRemaining -= count;
            }

            s.Write(footer, 0, footer.Length);
        }

        public static RSAParameters ReadRSAPublicKey(Stream s)
        {
            return DEREncoding.DecodeRSAPublicKey(ReadPem(s, "RSA PUBLIC KEY"));
        }

        #region private

        static byte[] ReadPem(Stream s, string label)
        {
            string begin = "-----BEGIN " + label + "-----";
            string end = "-----END " + label + "-----";
            PemScanner scanner = new PemScanner(s);

            if (scanner.ReadLine() != begin)
                throw new IOException("The data should begin with header: " + begin);

            StringBuilder base64Data = new StringBuilder(2048);

            do
            {
                string line = scanner.ReadLine();
                if (line == null)
                    throw new EndOfStreamException();

                if (line == end)
                    break;

                if ((base64Data.Length >= MaxPemBodyLength) || (line.Length > (MaxPemBodyLength - base64Data.Length)))
                    throw new FormatException("PEM body exceeds the allowed maximum.");

                base64Data.Append(line);
            }
            while (true);

            return Convert.FromBase64String(base64Data.ToString());
        }

        sealed class PemScanner
        {
            readonly Stream _stream;
            readonly byte[] _pushed = new byte[3];
            int _pushedCount;
            int _bodyLength;

            public PemScanner(Stream stream)
            {
                _stream = stream;
                SkipUtf8Bom();
            }

            public string ReadLine()
            {
                byte[] buffer = new byte[128];
                int length = 0;

                while (true)
                {
                    int value = ReadByte();
                    if (value < 0)
                    {
                        if (length == 0)
                            return null;

                        break;
                    }

                    if (value == '\n')
                        break;

                    if (value == '\r')
                    {
                        int next = ReadByte();
                        if ((next >= 0) && (next != '\n'))
                            Push((byte)next);

                        break;
                    }

                    if (length >= MaxPemLineLength)
                        throw new FormatException("PEM line exceeds the allowed maximum.");

                    if (_bodyLength >= MaxPemBodyLength)
                        throw new FormatException("PEM body exceeds the allowed maximum.");

                    if (length == buffer.Length)
                    {
                        int grown = buffer.Length * 2;
                        if ((grown < buffer.Length) || (grown > MaxPemLineLength))
                            grown = MaxPemLineLength;

                        if (grown <= buffer.Length)
                            throw new FormatException("PEM line exceeds the allowed maximum.");

                        Array.Resize(ref buffer, grown);
                    }

                    buffer[length++] = (byte)value;
                    _bodyLength++;
                }

                return Encoding.UTF8.GetString(buffer, 0, length);
            }

            void SkipUtf8Bom()
            {
                int first = ReadByte();
                if (first < 0)
                    return;

                if (first != 0xEF)
                {
                    Push((byte)first);
                    return;
                }

                int second = ReadByte();
                int third = ReadByte();
                if ((second == 0xBB) && (third == 0xBF))
                    return;

                if (third >= 0)
                    Push((byte)third);

                if (second >= 0)
                    Push((byte)second);

                Push((byte)first);
            }

            int ReadByte()
            {
                if (_pushedCount > 0)
                {
                    _pushedCount--;
                    return _pushed[_pushedCount];
                }

                return _stream.ReadByte();
            }

            void Push(byte value)
            {
                _pushed[_pushedCount++] = value;
            }
        }

        #endregion

        public static void WriteRSAPublicKey(RSAParameters parameters, Stream s)
        {
            byte[] header = Encoding.UTF8.GetBytes("-----BEGIN RSA PUBLIC KEY-----\n");
            byte[] footer = Encoding.UTF8.GetBytes("-----END RSA PUBLIC KEY-----\n");
            byte[] base64data;

            //get base64 encoded DER formatted data
            base64data = Encoding.UTF8.GetBytes(Convert.ToBase64String(DEREncoding.EncodeRSAPublicKey(parameters)));

            //write PEM format
            s.Write(header, 0, header.Length);

            int offset = 0;
            int bytesRemaining = base64data.Length;
            int count = 64;

            while (bytesRemaining > 0)
            {
                if (bytesRemaining < count)
                    count = bytesRemaining;

                s.Write(base64data, offset, count);
                s.WriteByte(0x0A);

                offset += count;
                bytesRemaining -= count;
            }

            s.Write(footer, 0, footer.Length);
        }
    }
}
