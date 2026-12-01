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
using System.Security.Cryptography;
using System.Text;

namespace TechnitiumLibrary.Security.Cryptography
{
    public enum KeyAgreementKeyDerivationFunction
    {
        Unknown = 0,
        Hash = 1,
        Hmac = 2
    }

    public enum KeyAgreementKeyDerivationHashAlgorithm
    {
        Unknown = 0,
        SHA256 = 1,
        SHA384 = 2,
        SHA512 = 3
    }

    public abstract class KeyAgreement
    {
        #region variables

        readonly KeyAgreementKeyDerivationFunction _kdFunc = KeyAgreementKeyDerivationFunction.Hash;
        readonly KeyAgreementKeyDerivationHashAlgorithm _kdHashAlgo = KeyAgreementKeyDerivationHashAlgorithm.SHA256;
        byte[] _hmacKey;

        #endregion

        #region constructor

        protected KeyAgreement(KeyAgreementKeyDerivationFunction kdFunc, KeyAgreementKeyDerivationHashAlgorithm kdHashAlgo)
        {
            _kdFunc = kdFunc;
            _kdHashAlgo = kdHashAlgo;
        }

        #endregion

        #region public

        public byte[] DeriveKeyMaterial(byte[] otherPartyPublicKey)
        {
            return DeriveKeyMaterial(otherPartyPublicKey, context: "");
        }

        // HKDF binds the derived key to both public keys and a caller context so two protocols that share Z cannot collide.
        public byte[] DeriveKeyMaterial(byte[] otherPartyPublicKey, string context)
        {
            if (otherPartyPublicKey is null)
                throw new ArgumentNullException(nameof(otherPartyPublicKey));

            context ??= "";

            byte[] sharedSecret = ComputeKey(otherPartyPublicKey);
            EnsureValidSharedSecret(sharedSecret);

            byte[] localPublicKey = GetPublicKey();
            byte[] info = BuildTranscriptInfo(localPublicKey, otherPartyPublicKey, context);
            HashAlgorithmName hashName = GetHashAlgorithmName();
            int outputLength = GetHashOutputLength();

            byte[] salt;
            switch (_kdFunc)
            {
                case KeyAgreementKeyDerivationFunction.Hash:
                    salt = Array.Empty<byte>();
                    break;

                case KeyAgreementKeyDerivationFunction.Hmac:
                    if (_hmacKey is null)
                        throw new ArgumentNullException(nameof(HmacKey));

                    salt = _hmacKey;
                    break;

                default:
                    throw new CryptoException("Key derivation function not supported.");
            }

            return HKDF.DeriveKey(hashName, sharedSecret, outputLength, salt, info);
        }

        #endregion

        #region private

        static void EnsureValidSharedSecret(byte[] sharedSecret)
        {
            if ((sharedSecret is null) || (sharedSecret.Length == 0))
                throw new CryptoException("Key agreement shared secret is empty.");

            bool allZero = true;
            bool allOnes = true;
            for (int i = 0; i < sharedSecret.Length; i++)
            {
                if (sharedSecret[i] != 0)
                    allZero = false;
                if (sharedSecret[i] != 0xFF)
                    allOnes = false;
            }

            if (allZero || allOnes)
                throw new CryptoException("Key agreement shared secret is invalid.");

            // Reject Z == 1 for fixed-width big-endian encodings.
            bool isOne = sharedSecret[sharedSecret.Length - 1] == 1;
            if (isOne)
            {
                for (int i = 0; i < sharedSecret.Length - 1; i++)
                {
                    if (sharedSecret[i] != 0)
                    {
                        isOne = false;
                        break;
                    }
                }
            }

            if (isOne)
                throw new CryptoException("Key agreement shared secret is invalid.");
        }

        static byte[] BuildTranscriptInfo(byte[] localPublicKey, byte[] otherPartyPublicKey, string context)
        {
            // Order the public keys lexicographically so both peers produce the same info.
            byte[] first = localPublicKey;
            byte[] second = otherPartyPublicKey;
            if (CompareUnsigned(localPublicKey, otherPartyPublicKey) > 0)
            {
                first = otherPartyPublicKey;
                second = localPublicKey;
            }

            byte[] contextBytes = Encoding.UTF8.GetBytes(context);
            byte[] info = new byte[4 + first.Length + 4 + second.Length + 4 + contextBytes.Length];
            int offset = 0;
            WriteLengthPrefixed(info, ref offset, first);
            WriteLengthPrefixed(info, ref offset, second);
            WriteLengthPrefixed(info, ref offset, contextBytes);
            return info;
        }

        static void WriteLengthPrefixed(byte[] destination, ref int offset, byte[] value)
        {
            BinaryPrimitivesWriteInt32BigEndian(destination.AsSpan(offset, 4), value.Length);
            offset += 4;
            Buffer.BlockCopy(value, 0, destination, offset, value.Length);
            offset += value.Length;
        }

        static void BinaryPrimitivesWriteInt32BigEndian(Span<byte> destination, int value)
        {
            destination[0] = (byte)(value >> 24);
            destination[1] = (byte)(value >> 16);
            destination[2] = (byte)(value >> 8);
            destination[3] = (byte)value;
        }

        static int CompareUnsigned(byte[] left, byte[] right)
        {
            int length = Math.Min(left.Length, right.Length);
            for (int i = 0; i < length; i++)
            {
                int cmp = left[i].CompareTo(right[i]);
                if (cmp != 0)
                    return cmp;
            }

            return left.Length.CompareTo(right.Length);
        }

        HashAlgorithmName GetHashAlgorithmName()
        {
            switch (_kdHashAlgo)
            {
                case KeyAgreementKeyDerivationHashAlgorithm.SHA256:
                    return HashAlgorithmName.SHA256;
                case KeyAgreementKeyDerivationHashAlgorithm.SHA384:
                    return HashAlgorithmName.SHA384;
                case KeyAgreementKeyDerivationHashAlgorithm.SHA512:
                    return HashAlgorithmName.SHA512;
                default:
                    throw new CryptoException("Key derivation hash algorithm not supported.");
            }
        }

        int GetHashOutputLength()
        {
            switch (_kdHashAlgo)
            {
                case KeyAgreementKeyDerivationHashAlgorithm.SHA256:
                    return 32;
                case KeyAgreementKeyDerivationHashAlgorithm.SHA384:
                    return 48;
                case KeyAgreementKeyDerivationHashAlgorithm.SHA512:
                    return 64;
                default:
                    throw new CryptoException("Key derivation hash algorithm not supported.");
            }
        }

        #endregion

        #region abstract

        public abstract byte[] GetPublicKey();

        protected abstract byte[] ComputeKey(byte[] otherPartyPublicKey);

        #endregion

        #region properties

        public KeyAgreementKeyDerivationFunction KeyDerivationFunction
        { get { return _kdFunc; } }

        public KeyAgreementKeyDerivationHashAlgorithm KeyDerivationHashAlgorithm
        { get { return _kdHashAlgo; } }

        public byte[] HmacKey
        {
            get { return _hmacKey; }
            set { _hmacKey = value; }
        }

        #endregion
    }
}
