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
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Security.Cryptography
{
    public enum SymmetricEncryptionAlgorithm : byte
    {
        Unknown = 0,
        DES = 1,
        RC2 = 2,
        TripleDES = 3,
        RC4 = 4,
        Rijndael = 5
    }

    public sealed class SymmetricCryptoKey : IDisposable
    {
        #region variables

        readonly SymmetricAlgorithm _symAlgo;
        readonly SymmetricEncryptionAlgorithm _cryptoAlgo;

        #endregion

        #region constructor

        static SymmetricCryptoKey()
        {
            CryptoConfig.AddAlgorithm(typeof(RC4Managed), "RC4");
        }

        public SymmetricCryptoKey(SymmetricEncryptionAlgorithm cryptoAlgo, int keySize, PaddingMode padding = PaddingMode.ISO10126, bool allowLegacyAlgorithms = false)
        {
            EnsureAlgorithmAllowed(cryptoAlgo, allowLegacyAlgorithms);
            _symAlgo = CreateAlgorithm(cryptoAlgo);
            _symAlgo.KeySize = keySize;
            _symAlgo.Padding = padding;
            _symAlgo.Mode = CipherMode.CBC;
            _symAlgo.GenerateKey();
            _symAlgo.GenerateIV();

            _cryptoAlgo = cryptoAlgo;
        }

        public SymmetricCryptoKey(SymmetricEncryptionAlgorithm cryptoAlgo, byte[] key, byte[] IV = null, PaddingMode padding = PaddingMode.ISO10126, bool allowLegacyAlgorithms = false)
        {
            EnsureAlgorithmAllowed(cryptoAlgo, allowLegacyAlgorithms);
            _symAlgo = CreateAlgorithm(cryptoAlgo);
            _symAlgo.KeySize = key.Length * 8;
            _symAlgo.Padding = padding;
            _symAlgo.Mode = CipherMode.CBC;
            _symAlgo.Key = key;

            if (IV == null)
                _symAlgo.GenerateIV();
            else
                _symAlgo.IV = IV;

            _cryptoAlgo = cryptoAlgo;
        }

        public SymmetricCryptoKey(Stream s, bool allowLegacyAlgorithms = false)
        {
            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "SK")
                throw new CryptoException("Invalid SymmetricCryptoKey format.");

            byte version = bR.ReadByte();

            switch (version) //version
            {
                case 1:
                case 2:
                    //algorithm
                    _cryptoAlgo = (SymmetricEncryptionAlgorithm)bR.ReadByte();
                    EnsureAlgorithmAllowed(_cryptoAlgo, allowLegacyAlgorithms);
                    _symAlgo = CreateAlgorithm(_cryptoAlgo);

                    //key
                    _symAlgo.Key = bR.ReadExactBytes(bR.ReadByte());

                    //IV
                    _symAlgo.IV = bR.ReadExactBytes(bR.ReadByte());

                    //padding
                    if (version == 1)
                        _symAlgo.Padding = PaddingMode.ISO10126;
                    else
                        _symAlgo.Padding = (PaddingMode)bR.ReadByte();

                    _symAlgo.Mode = CipherMode.CBC;
                    break;

                default:
                    throw new CryptoException("SymmetricCryptoKey format version not supported.");
            }
        }

        #endregion

        #region private

        internal static bool IsLegacyAlgorithm(SymmetricEncryptionAlgorithm cryptoAlgo)
        {
            return (cryptoAlgo == SymmetricEncryptionAlgorithm.DES)
                || (cryptoAlgo == SymmetricEncryptionAlgorithm.RC2)
                || (cryptoAlgo == SymmetricEncryptionAlgorithm.RC4);
        }

        static void EnsureAlgorithmAllowed(SymmetricEncryptionAlgorithm cryptoAlgo, bool allowLegacyAlgorithms)
        {
            if (IsLegacyAlgorithm(cryptoAlgo) && !allowLegacyAlgorithms)
                throw new CryptoException("Legacy symmetric algorithm is disabled; pass allowLegacyAlgorithms to opt in for DES, RC2, or RC4.");
        }

        static SymmetricAlgorithm CreateAlgorithm(SymmetricEncryptionAlgorithm cryptoAlgo)
        {
            switch (cryptoAlgo)
            {
                case SymmetricEncryptionAlgorithm.DES:
                    return DES.Create();

                case SymmetricEncryptionAlgorithm.RC2:
                    return RC2.Create();

                case SymmetricEncryptionAlgorithm.TripleDES:
                    return TripleDES.Create();

                case SymmetricEncryptionAlgorithm.RC4:
                    return new RC4Managed();

                case SymmetricEncryptionAlgorithm.Rijndael:
                    return Aes.Create();

                default:
                    throw new CryptoException("Symmetric encryption algorithm not supported.");
            }
        }

        #endregion

        #region IDisposable

        bool _disposed = false;

        public void Dispose()
        {
            Dispose(true);
        }

        private void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                if (_symAlgo != null)
                    _symAlgo.Dispose();
            }

            _disposed = true;
        }

        #endregion

        #region public

        public void GenerateIV()
        {
            _symAlgo.GenerateIV();
        }

        public void WriteTo(Stream s)
        {
            s.Write(Encoding.ASCII.GetBytes("SK"), 0, 2); //format
            s.WriteByte((byte)2); //version

            //algorithm
            s.WriteByte((byte)_cryptoAlgo);

            //key
            s.WriteByte(Convert.ToByte(_symAlgo.Key.Length));
            s.Write(_symAlgo.Key, 0, _symAlgo.Key.Length);

            //IV
            s.WriteByte(Convert.ToByte(_symAlgo.IV.Length));
            s.Write(_symAlgo.IV, 0, _symAlgo.IV.Length);

            //padding
            s.WriteByte(Convert.ToByte(_symAlgo.Padding));
        }

        #endregion

        #region Symmetric Crypto Key Methods

        public ICryptoTransform GetEncryptor()
        {
            return _symAlgo.CreateEncryptor();
        }

        public ICryptoTransform GetDecryptor()
        {
            return _symAlgo.CreateDecryptor();
        }

        public CryptoStream GetCryptoStreamWriter(Stream s)
        {
            return new CryptoStream(s, _symAlgo.CreateEncryptor(), CryptoStreamMode.Write);
        }

        public CryptoStream GetCryptoStreamReader(Stream s)
        {
            return new CryptoStream(s, _symAlgo.CreateDecryptor(), CryptoStreamMode.Read);
        }

        // Authenticated framing: IV || ciphertext || HMAC-SHA256(key, IV||ciphertext). A fresh IV is drawn for every Encrypt.
        public void Encrypt(Stream clearText, Stream cipherText, int bufferSize = 4096)
        {
            _symAlgo.GenerateIV();
            byte[] iv = (byte[])_symAlgo.IV.Clone();
            cipherText.Write(iv, 0, iv.Length);

            using (MemoryStream payload = new MemoryStream())
            {
                payload.Write(iv, 0, iv.Length);

                using (CryptoStream cW = new CryptoStream(payload, _symAlgo.CreateEncryptor(_symAlgo.Key, iv), CryptoStreamMode.Write, leaveOpen: true))
                {
                    clearText.CopyTo(cW, bufferSize);
                    cW.FlushFinalBlock();
                }

                byte[] framed = payload.ToArray(); // IV || ciphertext
                byte[] mac = ComputeFrameMac(framed);
                cipherText.Write(framed, iv.Length, framed.Length - iv.Length);
                cipherText.Write(mac, 0, mac.Length);
            }
        }

        public void Decrypt(Stream cipherText, Stream clearText, int bufferSize = 4096)
        {
            int ivLength = _symAlgo.IV.Length;
            byte[] iv = cipherText.ReadExactly(ivLength);

            using (MemoryStream buffered = new MemoryStream())
            {
                cipherText.CopyTo(buffered, bufferSize);
                byte[] rest = buffered.ToArray(); // ciphertext || MAC
                if (rest.Length < 32)
                    throw new CryptoException("SymmetricCryptoKey ciphertext is truncated.");

                int cipherLength = rest.Length - 32;
                byte[] frame = new byte[ivLength + cipherLength];
                Buffer.BlockCopy(iv, 0, frame, 0, ivLength);
                Buffer.BlockCopy(rest, 0, frame, ivLength, cipherLength);
                byte[] mac = new byte[32];
                Buffer.BlockCopy(rest, cipherLength, mac, 0, 32);

                byte[] expected = ComputeFrameMac(frame);
                if (!CryptographicOperations.FixedTimeEquals(expected, mac))
                    throw new CryptoException("SymmetricCryptoKey authentication failed.");

                using (MemoryStream cipherOnly = new MemoryStream(rest, 0, cipherLength, writable: false))
                using (CryptoStream cR = new CryptoStream(cipherOnly, _symAlgo.CreateDecryptor(_symAlgo.Key, iv), CryptoStreamMode.Read))
                {
                    cR.CopyTo(clearText, bufferSize);
                }
            }
        }

        byte[] ComputeFrameMac(byte[] ivAndCiphertext)
        {
            // Separate MAC key material from the encryption key so a pure-encryptor cannot forge tags.
            byte[] macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, _symAlgo.Key, 32, Array.Empty<byte>(), Encoding.ASCII.GetBytes("TechnitiumLibrary.SymmetricCryptoKey.HMAC"));
            try
            {
                return HMACSHA256.HashData(macKey, ivAndCiphertext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(macKey);
            }
        }

        #endregion

        #region properties

        public SymmetricEncryptionAlgorithm Algorithm
        { get { return _cryptoAlgo; } }

        public int BlockSize
        { get { return _symAlgo.BlockSize; } }

        public int KeySize
        { get { return _symAlgo.KeySize; } }

        public byte[] IV
        {
            get { return _symAlgo.IV; }
            set { _symAlgo.IV = value; }
        }

        #endregion
    }
}