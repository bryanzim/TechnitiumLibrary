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

        // HKDF binds the derived key to the group, both public keys, and a caller context.
        public byte[] DeriveKeyMaterial(byte[] otherPartyPublicKey, string context)
        {
            if (otherPartyPublicKey is null)
                throw new ArgumentNullException(nameof(otherPartyPublicKey));

            if ((_kdFunc == KeyAgreementKeyDerivationFunction.Hmac) && (_hmacKey is null))
                throw new ArgumentNullException(nameof(HmacKey));

            if ((_kdFunc != KeyAgreementKeyDerivationFunction.Hash) && (_kdFunc != KeyAgreementKeyDerivationFunction.Hmac))
                throw new CryptoException("Key derivation function not supported.");

            context ??= "";

            byte[] sharedSecret = ComputeKey(otherPartyPublicKey);
            try
            {
                EnsureValidSharedSecret(sharedSecret);

                byte[] localPublicKey = GetPublicKey();
                if (localPublicKey is null)
                    throw new CryptoException("Key agreement public key is missing.");

                byte[] groupId = GetGroupIdentifier() ?? Array.Empty<byte>();
                byte[] transcript = BuildTranscript(groupId, localPublicKey, otherPartyPublicKey, context);

                // Salt and info both carry the group, both public keys, and the caller context.
                byte[] salt = (_kdFunc == KeyAgreementKeyDerivationFunction.Hmac) ? AppendBlock(transcript, _hmacKey) : transcript;
                byte[] info = new byte[transcript.Length + 2];
                Buffer.BlockCopy(transcript, 0, info, 0, transcript.Length);
                info[transcript.Length] = (byte)_kdFunc;
                info[transcript.Length + 1] = (byte)_kdHashAlgo;

                return HKDF.DeriveKey(GetHashAlgorithmName(), sharedSecret, GetHashOutputLength(), salt, info);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sharedSecret);
            }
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

        static byte[] BuildTranscript(byte[] groupId, byte[] localPublicKey, byte[] otherPartyPublicKey, string context)
        {
            // Order the public keys lexicographically so both peers produce the same transcript.
            byte[] first = localPublicKey;
            byte[] second = otherPartyPublicKey;
            if (CompareUnsigned(localPublicKey, otherPartyPublicKey) > 0)
            {
                first = otherPartyPublicKey;
                second = localPublicKey;
            }

            byte[] label = Encoding.ASCII.GetBytes("TechnitiumLibrary.KeyAgreement.v1");
            byte[] contextBytes = Encoding.UTF8.GetBytes(context);
            byte[] transcript = new byte[label.Length + 4 + groupId.Length + 4 + first.Length + 4 + second.Length + 4 + contextBytes.Length];
            Buffer.BlockCopy(label, 0, transcript, 0, label.Length);
            int offset = label.Length;
            WriteLengthPrefixed(transcript, ref offset, groupId);
            WriteLengthPrefixed(transcript, ref offset, first);
            WriteLengthPrefixed(transcript, ref offset, second);
            WriteLengthPrefixed(transcript, ref offset, contextBytes);
            return transcript;
        }

        static byte[] AppendBlock(byte[] transcript, byte[] value)
        {
            byte[] combined = new byte[transcript.Length + 4 + value.Length];
            Buffer.BlockCopy(transcript, 0, combined, 0, transcript.Length);
            int offset = transcript.Length;
            WriteLengthPrefixed(combined, ref offset, value);
            return combined;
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

        protected virtual byte[] GetGroupIdentifier()
        {
            return Array.Empty<byte>();
        }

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
