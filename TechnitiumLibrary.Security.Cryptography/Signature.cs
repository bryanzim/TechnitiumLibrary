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
    public sealed class Signature
    {
        #region variables

        const int MaxNestingDepth = 8;
        const byte FormatVersion1 = 1;
        const byte FormatVersion2 = 2;

        readonly byte _version;
        readonly byte[] _signedHash;
        readonly string _hashAlgo;
        readonly AsymmetricEncryptionAlgorithm _signAlgo;
        readonly Certificate _signingCert;

        #endregion

        #region constructor

        public Signature(byte[] hash, string hashAlgo, Certificate signingCert, AsymmetricCryptoKey privateKey)
        {
            _version = FormatVersion2;
            _hashAlgo = hashAlgo;
            _signAlgo = privateKey.Algorithm;
            _signingCert = signingCert;
            _signedHash = privateKey.Sign(BindHash(hash, signingCert, hashAlgo), hashAlgo);
        }

        public Signature(Stream data, string hashAlgo, Certificate signingCert, AsymmetricCryptoKey privateKey)
        {
            _version = FormatVersion2;
            _hashAlgo = hashAlgo;
            _signAlgo = privateKey.Algorithm;
            _signingCert = signingCert;

            byte[] hash;
            using (HashAlgorithm hasher = HashAlgorithms.Create(hashAlgo))
                hash = hasher.ComputeHash(data);

            _signedHash = privateKey.Sign(BindHash(hash, signingCert, hashAlgo), hashAlgo);
        }

        public Signature(Stream s)
            : this(s, 0)
        { }

        internal Signature(Stream s, int depth)
        {
            if (depth > MaxNestingDepth)
                throw new InvalidCertificateException("Signature nesting exceeds the maximum depth.");

            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "SN") //format
                throw new CryptoException("Invalid signature format.");

            byte version = bR.ReadByte();
            switch (version) //version 
            {
                case FormatVersion1:
                case FormatVersion2:
                    _version = version;
                    _signedHash = bR.ReadExactBytes(bR.ReadUInt16());
                    _hashAlgo = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    _signAlgo = (AsymmetricEncryptionAlgorithm)bR.ReadByte();

                    int certificateFlag = s.ReadByte();
                    if (certificateFlag < 0)
                        throw new EndOfStreamException();

                    if (certificateFlag == 1)
                        _signingCert = new Certificate(s, depth + 1);
                    else if (certificateFlag != 0)
                        throw new CryptoException("Invalid signature certificate flag.");

                    break;

                default:
                    throw new CryptoException("Signature format version not supported.");
            }
        }

        #endregion

        #region private

        static byte[] BindHash(byte[] hash, Certificate signingCert, string hashAlgo)
        {
            byte[] issuerDigest = Certificate.ComputeIssuerDigest(signingCert, hashAlgo);
            byte[] material = new byte[hash.Length + issuerDigest.Length];
            Buffer.BlockCopy(hash, 0, material, 0, hash.Length);
            Buffer.BlockCopy(issuerDigest, 0, material, hash.Length, issuerDigest.Length);

            using (HashAlgorithm hasher = HashAlgorithms.Create(hashAlgo))
                return hasher.ComputeHash(material);
        }

        byte[] SignedMaterial(byte[] hash)
        {
            // Version 1 signed the certificate hash alone, so an attached issuer cannot be bound after the fact.
            if (_version == FormatVersion1)
                return hash;

            return BindHash(hash, _signingCert, _hashAlgo);
        }

        #endregion

        #region public

        public bool Verify(Stream data, Certificate[] trustedRootCAs)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(_hashAlgo))
                return Verify(hash.ComputeHash(data), trustedRootCAs);
        }

        public bool Verify(byte[] hash, Certificate[] trustedRootCAs)
        {
            if (_signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            HashAlgorithms.EnsureAllowedForVerification(_hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(_signingCert.PublicKeyEncryptionAlgorithm, _signingCert.PublicKeyXML);

            if (AsymmetricCryptoKey.Verify(SignedMaterial(hash), _signedHash, _hashAlgo, _signingCert))
            {
                _signingCert.Verify(trustedRootCAs);

                return true;
            }
            else
            {
                return false;
            }
        }

        public bool Verify(byte[] hash, Certificate signingCert)
        {
            if (signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            HashAlgorithms.EnsureAllowedForVerification(_hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);

            return AsymmetricCryptoKey.Verify(SignedMaterial(hash), _signedHash, _hashAlgo, signingCert);
        }

        public void WriteTo(Stream s)
        {
            s.Write(Encoding.ASCII.GetBytes("SN"), 0, 2); //format
            s.WriteByte(_version);

            s.Write(BitConverter.GetBytes(Convert.ToUInt16(_signedHash.Length)), 0, 2);
            s.Write(_signedHash, 0, _signedHash.Length);

            s.WriteByte(Convert.ToByte(_hashAlgo.Length));
            s.Write(Encoding.ASCII.GetBytes(_hashAlgo), 0, _hashAlgo.Length);

            s.WriteByte((byte)_signAlgo);

            if (_signingCert == null)
            {
                s.WriteByte((byte)0);
            }
            else
            {
                s.WriteByte((byte)1);
                _signingCert.WriteTo(s);
            }
        }

        public override bool Equals(object obj)
        {
            if (obj is null)
                return false;

            if (ReferenceEquals(this, obj))
                return true;

            Signature s = obj as Signature;

            if (s == null)
                return false;

            if (s._version != _version)
                return false;

            if (s._hashAlgo != _hashAlgo)
                return false;

            if (s._signedHash.Length != _signedHash.Length)
                return false;

            for (int i = 0; i < _signedHash.Length; i++)
                if (s._signedHash[i] != _signedHash[i])
                    return false;

            if (s._signingCert == _signingCert)
                return true;

            if ((s._signingCert is null) || (_signingCert is null))
                return false;

            return s._signingCert.Equals(_signingCert);
        }

        public override int GetHashCode()
        {
            HashCode hash = new HashCode();
            hash.Add(_version);
            hash.Add(_hashAlgo);
            hash.AddBytes(_signedHash);
            hash.Add(_signingCert);
            return hash.ToHashCode();
        }

        public override string ToString()
        {
            return "<Signature>" + Convert.ToBase64String(_signedHash) + "</Signature>";
        }

        #endregion

        #region properties

        public byte Version
        { get { return _version; } }

        public string HashAlgorithm
        { get { return _hashAlgo; } }

        public AsymmetricEncryptionAlgorithm SignatureAlgorithm
        { get { return _signAlgo; } }

        public Certificate SigningCertificate
        { get { return _signingCert; } }

        #endregion
    }
}