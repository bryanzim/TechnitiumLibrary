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
    [Flags]
    public enum SignatureVerifyOptions
    {
        /// <summary>Strict defaults: version 2 signatures only, and the signing certificate must have the <see cref="CertificateCapability.SignDocument"/> capability.</summary>
        None = 0,

        /// <summary>Accepts legacy version 1 signatures, which do not bind the signing certificate.</summary>
        AllowVersion1 = 1,

        /// <summary>Accepts any certificate capability that can produce signatures (CA, user-certificate, and domain signing certificates) instead of requiring SignDocument.</summary>
        AllowAnySigningCapability = 2
    }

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

        // By default only a SignDocument certificate may produce document signatures; the broader signing capabilities are an explicit opt-in.
        static void EnsureCanSign(Certificate signingCert, bool allowAnySigningCapability)
        {
            if (!allowAnySigningCapability)
            {
                if (signingCert.Capability != CertificateCapability.SignDocument)
                    throw new InvalidCertificateException("Signing certificate capability '" + signingCert.Capability + "' is not SignDocument; use SignatureVerifyOptions.AllowAnySigningCapability or the CertificateCapability overload to accept it.");

                return;
            }

            switch (signingCert.Capability)
            {
                case CertificateCapability.SignDocument:
                case CertificateCapability.SignCACertificate:
                case CertificateCapability.SignAnyUserCertificate:
                case CertificateCapability.SignDomainUserCertificate:
                    return;

                default:
                    throw new InvalidCertificateException("Signing certificate capability '" + signingCert.Capability + "' does not permit creating signatures.");
            }
        }

        static void EnsureCapability(Certificate signingCert, CertificateCapability required)
        {
            if (signingCert.Capability != required)
                throw new InvalidCertificateException("Signing certificate capability '" + signingCert.Capability + "' does not match the required capability '" + required + "'.");
        }

        // Version 1 signed the hash alone, so the attached issuer is not bound. Document verification rejects it unless the caller opts in.
        void EnsureVersionAccepted(bool allowVersion1)
        {
            if ((_version == FormatVersion1) && !allowVersion1)
                throw new InvalidCertificateException("Version 1 signatures do not bind the signing certificate and are not accepted; use the allowVersion1 overload to verify legacy signatures.");
        }

        // allowVersion1 also lets a legacy (version 1) signing certificate verify; the issuer-signature path passes true for the signature only and keeps the certificate check strict.
        bool VerifyWithTrustedRoots(byte[] hash, Certificate[] trustedRootCAs, bool allowVersion1 = false, bool allowVersion1SigningCertificate = false)
        {
            EnsureVersionAccepted(allowVersion1);
            HashAlgorithms.EnsureAllowedForVerification(_hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(_signingCert.PublicKeyEncryptionAlgorithm, _signingCert.PublicKeyXML);

            if (AsymmetricCryptoKey.Verify(SignedMaterial(hash), _signedHash, _hashAlgo, _signingCert))
            {
                _signingCert.Verify(trustedRootCAs, allowVersion1SigningCertificate);

                return true;
            }
            else
            {
                return false;
            }
        }

        bool VerifyWithCertificate(byte[] hash, Certificate signingCert, bool allowVersion1 = false)
        {
            EnsureVersionAccepted(allowVersion1);
            HashAlgorithms.EnsureAllowedForVerification(_hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);

            return AsymmetricCryptoKey.Verify(SignedMaterial(hash), _signedHash, _hashAlgo, signingCert);
        }

        #endregion

        #region public

        /// <summary>
        /// Verifies the signature and the signing certificate chain. By default the signing certificate must have the
        /// <see cref="CertificateCapability.SignDocument"/> capability; certificates that only sign other certificates, or that are
        /// <see cref="CertificateCapability.None"/> or <see cref="CertificateCapability.UserAuthentication"/>, are rejected.
        /// Pass <see cref="SignatureVerifyOptions.AllowAnySigningCapability"/> to accept the broader signing capabilities, or use the overload
        /// that takes a <see cref="CertificateCapability"/> to require another exact purpose.
        /// </summary>
        public bool Verify(Stream data, Certificate[] trustedRootCAs)
        {
            return Verify(data, trustedRootCAs, SignatureVerifyOptions.None);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[])"/>
        public bool Verify(byte[] hash, Certificate[] trustedRootCAs)
        {
            return Verify(hash, trustedRootCAs, SignatureVerifyOptions.None);
        }

        /// <summary>
        /// Verifies a legacy-capable signature. Version 1 signatures do not bind the signing certificate, so they are rejected unless
        /// <paramref name="allowVersion1"/> is true; see <see cref="Verify(Stream, Certificate[])"/>.
        /// </summary>
        public bool Verify(Stream data, Certificate[] trustedRootCAs, bool allowVersion1)
        {
            return Verify(data, trustedRootCAs, allowVersion1 ? SignatureVerifyOptions.AllowVersion1 : SignatureVerifyOptions.None);
        }

        /// <summary>
        /// Verifies the signature and the signing certificate chain with explicit relaxations; see <see cref="SignatureVerifyOptions"/>.
        /// </summary>
        public bool Verify(Stream data, Certificate[] trustedRootCAs, SignatureVerifyOptions options)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(_hashAlgo))
                return Verify(hash.ComputeHash(data), trustedRootCAs, options);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], bool)"/>
        public bool Verify(byte[] hash, Certificate[] trustedRootCAs, bool allowVersion1)
        {
            return Verify(hash, trustedRootCAs, allowVersion1 ? SignatureVerifyOptions.AllowVersion1 : SignatureVerifyOptions.None);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], SignatureVerifyOptions)"/>
        public bool Verify(byte[] hash, Certificate[] trustedRootCAs, SignatureVerifyOptions options)
        {
            if (_signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            EnsureCanSign(_signingCert, options.HasFlag(SignatureVerifyOptions.AllowAnySigningCapability));

            bool allowVersion1 = options.HasFlag(SignatureVerifyOptions.AllowVersion1);
            return VerifyWithTrustedRoots(hash, trustedRootCAs, allowVersion1, allowVersion1);
        }

        /// <summary>
        /// Verifies the signature and the signing certificate chain, and requires the signing certificate to have exactly
        /// the <paramref name="required"/> capability (for example <see cref="CertificateCapability.SignDocument"/> for document signatures).
        /// </summary>
        public bool Verify(Stream data, Certificate[] trustedRootCAs, CertificateCapability required)
        {
            return Verify(data, trustedRootCAs, required, allowVersion1: false);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], CertificateCapability)"/>
        public bool Verify(byte[] hash, Certificate[] trustedRootCAs, CertificateCapability required)
        {
            return Verify(hash, trustedRootCAs, required, allowVersion1: false);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], CertificateCapability)"/>
        /// <param name="allowVersion1">Accepts legacy version 1 signatures, which do not bind the signing certificate.</param>
        public bool Verify(Stream data, Certificate[] trustedRootCAs, CertificateCapability required, bool allowVersion1)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(_hashAlgo))
                return Verify(hash.ComputeHash(data), trustedRootCAs, required, allowVersion1);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], CertificateCapability, bool)"/>
        public bool Verify(byte[] hash, Certificate[] trustedRootCAs, CertificateCapability required, bool allowVersion1)
        {
            if (_signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            EnsureCapability(_signingCert, required);

            return VerifyWithTrustedRoots(hash, trustedRootCAs, allowVersion1, allowVersion1);
        }

        /// <summary>
        /// Verifies the signature against a certificate the caller already trusts. The certificate must be able to produce
        /// signatures; see <see cref="Verify(byte[], Certificate[])"/>.
        /// </summary>
        public bool Verify(byte[] hash, Certificate signingCert)
        {
            return Verify(hash, signingCert, SignatureVerifyOptions.None);
        }

        /// <inheritdoc cref="Verify(byte[], Certificate)"/>
        /// <param name="allowVersion1">Accepts legacy version 1 signatures, which do not bind the signing certificate.</param>
        public bool Verify(byte[] hash, Certificate signingCert, bool allowVersion1)
        {
            return Verify(hash, signingCert, allowVersion1 ? SignatureVerifyOptions.AllowVersion1 : SignatureVerifyOptions.None);
        }

        /// <inheritdoc cref="Verify(Stream, Certificate[], SignatureVerifyOptions)"/>
        public bool Verify(byte[] hash, Certificate signingCert, SignatureVerifyOptions options)
        {
            if (signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            EnsureCanSign(signingCert, options.HasFlag(SignatureVerifyOptions.AllowAnySigningCapability));

            return VerifyWithCertificate(hash, signingCert, options.HasFlag(SignatureVerifyOptions.AllowVersion1));
        }

        /// <summary>
        /// Verifies the signature against a certificate the caller already trusts, requiring that certificate to have exactly
        /// the <paramref name="required"/> capability.
        /// </summary>
        public bool Verify(byte[] hash, Certificate signingCert, CertificateCapability required)
        {
            return Verify(hash, signingCert, required, allowVersion1: false);
        }

        /// <inheritdoc cref="Verify(byte[], Certificate, CertificateCapability)"/>
        /// <param name="allowVersion1">Accepts legacy version 1 signatures, which do not bind the signing certificate.</param>
        public bool Verify(byte[] hash, Certificate signingCert, CertificateCapability required, bool allowVersion1)
        {
            if (signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            EnsureCapability(signingCert, required);

            return VerifyWithCertificate(hash, signingCert, allowVersion1);
        }

        // Used by Certificate.Verify, which validates issuer capabilities itself with certificate-specific rules
        // and gates legacy certificate versions with its own allowVersion1 option, so the signature version is not re-checked here.
        internal bool VerifyIssuerSignature(byte[] hash, Certificate[] trustedRootCAs)
        {
            if (_signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            return VerifyWithTrustedRoots(hash, trustedRootCAs, allowVersion1: true);
        }

        internal bool VerifyIssuerSignature(byte[] hash, Certificate signingCert)
        {
            if (signingCert == null)
                throw new InvalidCertificateException("Signature is missing a signing certificate.");

            return VerifyWithCertificate(hash, signingCert, allowVersion1: true);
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