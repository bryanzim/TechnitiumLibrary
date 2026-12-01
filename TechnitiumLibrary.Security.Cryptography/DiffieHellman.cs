/*
Technitium Library
Copyright (C) 2024  Shreyas Zare (shreyas@technitium.com)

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
using System.Numerics;
using System.Security.Cryptography;

namespace TechnitiumLibrary.Security.Cryptography
{
    public class DiffieHellman : KeyAgreement
    {
        #region variables

        readonly DiffieHellmanGroupType _group;
        readonly int _keySize;
        readonly BigInteger _p;
        readonly BigInteger _g;
        readonly BigInteger _privateKey;

        #endregion

        #region constructor

        public DiffieHellman(DiffieHellmanGroupType group, KeyAgreementKeyDerivationFunction kdFunc, KeyAgreementKeyDerivationHashAlgorithm kdHashAlgo)
            : base(kdFunc, kdHashAlgo)
        {
            _group = group;

            DiffieHellmanGroup dhg = DiffieHellmanGroup.GetGroup(_group);

            _keySize = dhg.KeySize;
            _p = dhg.P;
            _g = dhg.G;
            _privateKey = GeneratePrivateKey(_p);
        }

        public DiffieHellman(DiffieHellmanPublicKey publicKey, KeyAgreementKeyDerivationFunction kdFunc, KeyAgreementKeyDerivationHashAlgorithm kdHashAlgo)
            : base(kdFunc, kdHashAlgo)
        {
            // A built-in group (including custom p/g that matched one) is already trusted, and keys that
            // passed the safe-prime check on construction don't need a second Miller-Rabin pass.
            _group = publicKey.Group;
            _keySize = publicKey.KeySize;
            _p = publicKey.P;
            _g = publicKey.G;

            if ((_group == DiffieHellmanGroupType.None) && !publicKey.CustomModulusValidated)
                DiffieHellmanPublicKey.EnsureStrongCustomModulus(_keySize, _p, _g);

            _privateKey = GeneratePrivateKey(_p);
        }

        #endregion

        #region private

        // Safe-prime groups use subgroup order q = (p-1)/2. Sample uniformly in [1, q-1].
        internal static BigInteger GeneratePrivateKey(BigInteger p)
        {
            if (p <= 3)
                throw new CryptoException("DiffieHellman modulus is too small.");

            BigInteger q = (p - 1) >> 1;
            if (q <= 2)
                throw new CryptoException("DiffieHellman subgroup is too small.");

            return SampleBelow(q - 1) + BigInteger.One;
        }

        static BigInteger SampleBelow(BigInteger exclusiveUpper)
        {
            int byteLength = exclusiveUpper.GetByteCount(true);
            int excessBits = (byteLength * 8) - (int)exclusiveUpper.GetBitLength();
            byte[] buffer = new byte[byteLength];

            while (true)
            {
                RandomNumberGenerator.Fill(buffer);

                if (excessBits > 0)
                    buffer[0] &= (byte)(0xFF >> excessBits);

                BigInteger candidate = new BigInteger(buffer, isUnsigned: true, isBigEndian: true);
                if (candidate < exclusiveUpper)
                    return candidate;
            }
        }

        internal static void EnsureSharedSecretInRange(BigInteger sharedSecret, BigInteger p)
        {
            if ((sharedSecret <= BigInteger.One) || (sharedSecret >= (p - BigInteger.One)))
                throw new CryptoException("DiffieHellman shared secret is invalid.");
        }

        #endregion

        #region public

        public override byte[] GetPublicKey()
        {
            if (_group == DiffieHellmanGroupType.None)
                // The custom group was validated when this instance was constructed; don't repeat Miller-Rabin.
                return (new DiffieHellmanPublicKey(_keySize, _p, _g, BigInteger.ModPow(_g, _privateKey, _p), modulusAlreadyValidated: true)).PublicKey();
            else
                return (new DiffieHellmanPublicKey(_group, BigInteger.ModPow(_g, _privateKey, _p))).PublicKey();
        }

        #endregion

        #region protected

        protected override byte[] GetGroupIdentifier()
        {
            byte[] p = _p.ToByteArray(true, true);
            byte[] g = _g.ToByteArray(true, true);
            byte[] id = new byte[1 + 4 + 4 + p.Length + 4 + g.Length];
            int offset = 0;
            id[offset++] = (byte)_group;
            WriteInt32BigEndian(id, ref offset, _keySize);
            WriteInt32BigEndian(id, ref offset, p.Length);
            Buffer.BlockCopy(p, 0, id, offset, p.Length);
            offset += p.Length;
            WriteInt32BigEndian(id, ref offset, g.Length);
            Buffer.BlockCopy(g, 0, id, offset, g.Length);
            return id;
        }

        static void WriteInt32BigEndian(byte[] destination, ref int offset, int value)
        {
            destination[offset++] = (byte)(value >> 24);
            destination[offset++] = (byte)(value >> 16);
            destination[offset++] = (byte)(value >> 8);
            destination[offset++] = (byte)value;
        }

        protected override byte[] ComputeKey(byte[] otherPartyPublicKey)
        {
            // Compare group parameters to the local key before any Miller-Rabin work on a peer modulus.
            DiffieHellmanPublicKey opPublicKey = new DiffieHellmanPublicKey(otherPartyPublicKey, validateCustomModulus: false);

            if (opPublicKey.Group != _group)
                throw new CryptoException("DiffieHellman group mismatch.");

            if (opPublicKey.KeySize != _keySize)
                throw new CryptoException("DiffieHellman key size mismatch.");

            if (opPublicKey.P != _p)
                throw new CryptoException("DiffieHellman public key parameter P doesn't match.");

            if (opPublicKey.G != _g)
                throw new CryptoException("DiffieHellman public key parameter G doesn't match.");

            // P/G match the local group (already validated), so subgroup checks are against a trusted modulus.
            DiffieHellmanPublicKey.VerifyPublicKey(opPublicKey.KeySize, opPublicKey.P, opPublicKey.G, opPublicKey.X);

            BigInteger sharedSecret = BigInteger.ModPow(opPublicKey.X, _privateKey, _p);
            EnsureSharedSecretInRange(sharedSecret, _p);

            int modulusWidth = (int)((_p.GetBitLength() + 7) / 8);
            return ToFixedWidthUnsignedBigEndian(sharedSecret, modulusWidth);
        }

        static byte[] ToFixedWidthUnsignedBigEndian(BigInteger value, int length)
        {
            if ((length < 1) || (value.Sign < 0))
                throw new CryptoException("DiffieHellman shared secret is not a fixed-width unsigned integer.");

            byte[] raw = value.ToByteArray(true, true);
            if (raw.Length == length)
                return raw;

            if (raw.Length > length)
                throw new CryptoException("DiffieHellman shared secret is longer than the group size.");

            byte[] padded = new byte[length];
            Buffer.BlockCopy(raw, 0, padded, length - raw.Length, raw.Length);
            return padded;
        }

        #endregion

        #region properties

        public DiffieHellmanGroupType Group
        { get { return _group; } }

        public int KeySize
        { get { return _keySize; } }

        public BigInteger P
        { get { return _p; } }

        public BigInteger G
        { get { return _g; } }

        #endregion
    }
}
