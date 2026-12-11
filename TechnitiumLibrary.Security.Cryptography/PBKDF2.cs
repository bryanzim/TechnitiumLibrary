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
using System.Security.Cryptography;
using System.Text;

namespace TechnitiumLibrary.Security.Cryptography
{
    //reference: https://www.ietf.org/rfc/rfc2898.txt

    public class PBKDF2 : DeriveBytes
    {
        #region variables

        readonly HMAC _PRF;
        readonly byte[] _salt;
        readonly int _iterationCount;
        int _blockIndex = 1;
        byte[] _blockBuffer;
        int _blockBufferOffset;

        #endregion

        #region constructor

        public PBKDF2(HMAC PRF, byte[] salt, int iterationCount)
        {
            if (PRF is null)
                throw new ArgumentNullException(nameof(PRF));

            if (salt is null)
                throw new ArgumentNullException(nameof(salt));

            if (iterationCount < 1)
                throw new ArgumentOutOfRangeException(nameof(iterationCount));

            _PRF = PRF;
            _salt = (byte[])salt.Clone();
            _iterationCount = iterationCount;
        }

        #endregion

        #region static

        public static PBKDF2 CreateHMACSHA1(string password, byte[] salt, int iterationCount)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                return CreateHMACSHA1(passwordBytes, salt, iterationCount);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        public static PBKDF2 CreateHMACSHA1(byte[] password, byte[] salt, int iterationCount)
        {
            return new PBKDF2(new HMACSHA1(password), salt, iterationCount);
        }

        public static PBKDF2 CreateHMACSHA1(string password, int saltLength, int iterationCount)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                return CreateHMACSHA1(passwordBytes, saltLength, iterationCount);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        public static PBKDF2 CreateHMACSHA1(byte[] password, int saltLength, int iterationCount)
        {
            HMAC PRF = new HMACSHA1(password);

            byte[] salt = new byte[saltLength];
            RandomNumberGenerator.Fill(salt);

            return new PBKDF2(PRF, salt, iterationCount);
        }

        public static PBKDF2 CreateHMACSHA256(string password, byte[] salt, int iterationCount)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                return CreateHMACSHA256(passwordBytes, salt, iterationCount);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        public static PBKDF2 CreateHMACSHA256(byte[] password, byte[] salt, int iterationCount)
        {
            return new PBKDF2(new HMACSHA256(password), salt, iterationCount);
        }

        public static PBKDF2 CreateHMACSHA256(string password, int saltLength, int iterationCount)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                return CreateHMACSHA256(passwordBytes, saltLength, iterationCount);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        public static PBKDF2 CreateHMACSHA256(byte[] password, int saltLength, int iterationCount)
        {
            HMAC PRF = new HMACSHA256(password);

            byte[] salt = new byte[saltLength];
            RandomNumberGenerator.Fill(salt);

            return new PBKDF2(PRF, salt, iterationCount);
        }

        #endregion

        #region IDisposable

        private bool _disposed = false;

        protected override void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                if (_PRF != null)
                    _PRF.Dispose();

                ClearBlockBuffer();
            }

            _disposed = true;

            base.Dispose(disposing);
        }

        void ClearBlockBuffer()
        {
            if (_blockBuffer is null)
                return;

            CryptographicOperations.ZeroMemory(_blockBuffer);
            _blockBuffer = null;
            _blockBufferOffset = 0;
        }

        #endregion

        #region private

        private byte[] F(int i)
        {
            // F (P, S, c, i) = U_1 \xor U_2 \xor ... \xor U_c
            //    where

            //          U_1 = PRF (P, S || INT (i)) ,
            //          U_2 = PRF (P, U_1) ,
            //          ...
            //          U_c = PRF (P, U_{c-1}) .

            //Here, INT (i) is a four-octet encoding of the integer i, most
            //significant octet first.

            byte[] outputBuffer = null;
            byte[] U_x = new byte[_salt.Length + 4];

            //S || INT (i) — INT(i) is a four-octet big-endian encoding (RFC 2898).
            Buffer.BlockCopy(_salt, 0, U_x, 0, _salt.Length);
            BinaryPrimitives.WriteInt32BigEndian(U_x.AsSpan(_salt.Length, 4), i);

            for (int U_i = 0; U_i < _iterationCount; U_i++)
            {
                U_x = _PRF.ComputeHash(U_x);

                if (outputBuffer == null)
                {
                    outputBuffer = U_x;
                }
                else
                {
                    for (int j = 0; j < outputBuffer.Length; j++)
                        outputBuffer[j] ^= U_x[j];
                }
            }

            return outputBuffer;
        }

        #endregion

        #region overrides

        public override byte[] GetBytes(int dkLen)
        {
            if (dkLen < 0)
                throw new ArgumentOutOfRangeException(nameof(dkLen));

            int hLen = _PRF.HashSize / 8;
            byte[] dk = new byte[dkLen];
            int offset = 0;

            if (_blockBuffer != null)
            {
                int available = _blockBuffer.Length - _blockBufferOffset;
                if (available > 0)
                {
                    int take = available;
                    if (take > dkLen)
                        take = dkLen;

                    Buffer.BlockCopy(_blockBuffer, _blockBufferOffset, dk, 0, take);
                    _blockBufferOffset += take;
                    offset += take;

                    if (_blockBufferOffset >= _blockBuffer.Length)
                        ClearBlockBuffer();
                }
            }

            while (offset < dkLen)
            {
                byte[] block = F(_blockIndex);
                _blockIndex++;

                int remaining = dkLen - offset;
                if (remaining >= hLen)
                {
                    Buffer.BlockCopy(block, 0, dk, offset, hLen);
                    CryptographicOperations.ZeroMemory(block);
                    offset += hLen;
                }
                else
                {
                    Buffer.BlockCopy(block, 0, dk, offset, remaining);
                    _blockBuffer = block;
                    _blockBufferOffset = remaining;
                    offset += remaining;
                }
            }

            return dk;
        }

        public override void Reset()
        {
            _blockIndex = 1;
            ClearBlockBuffer();
        }

        #endregion

        #region properties

        public int IterationCount
        { get { return _iterationCount; } }

        public byte[] Salt
        { get { return (byte[])_salt.Clone(); } }

        #endregion
    }
}
