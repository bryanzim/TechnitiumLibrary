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
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Security.Cryptography
{
    public enum CertificateType : byte
    {
        User = 0,
        RootCA = 1,
        CA = 2
    }

    public enum CertificateCapability : byte
    {
        None = 0,
        SignCACertificate = 1,
        SignAnyUserCertificate = 2,
        SignDocument = 3,
        UserAuthentication = 4,
        SignDomainUserCertificate = 5
    }

    public sealed class Certificate
    {
        #region variables

        const int MaxNestingDepth = 8;
        const byte FormatVersion1 = 1;
        const byte FormatVersion2 = 2;
        const int MaxIssuerDigestLength = 64;

        static readonly DateTime _epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        byte _version;
        readonly CertificateType _type;

        readonly string _serialNumber;
        readonly CertificateProfile _issuedTo;
        readonly CertificateCapability _capability;

        readonly ulong _issuedOnUTC;
        readonly ulong _expiresOnUTC;

        readonly AsymmetricEncryptionAlgorithm _publicKeyEncryptionAlgorithm;
        readonly string _publicKeyXML;

        Uri _revocationUri;

        // Digest of the issuer certificate's canonical encoding. Empty input for a self-signed certificate.
        // Present only in format version 2, which is what Sign and SelfSign emit.
        byte[] _issuerDigest;

        Signature _issuerSignature;

        byte[] _lastHash;
        string _lastHashAlgo;

        #endregion

        #region constructor

        public Certificate(CertificateType type, string serialNumber, CertificateProfile issuedTo, CertificateCapability capability, DateTime issuedOnUTC, DateTime expiresOnUTC, AsymmetricEncryptionAlgorithm publicKeyEncryptionAlgorithm, string publicKeyXML)
        {
            if (issuedOnUTC > expiresOnUTC)
                throw new CryptoException("Invalid issue or expiry date. Issue date is greater than expiry date.");

            _version = FormatVersion1;
            _type = type;

            _serialNumber = serialNumber;
            _issuedTo = issuedTo;
            _capability = capability;

            _issuedOnUTC = Convert.ToUInt64((issuedOnUTC - _epoch).TotalSeconds);
            _expiresOnUTC = Convert.ToUInt64((expiresOnUTC - _epoch).TotalSeconds);

            _publicKeyEncryptionAlgorithm = publicKeyEncryptionAlgorithm;
            _publicKeyXML = publicKeyXML;
        }

        public Certificate(Stream s)
            : this(s, 0)
        { }

        internal Certificate(Stream s, int depth)
        {
            if (depth > MaxNestingDepth)
                throw new InvalidCertificateException("Certificate nesting exceeds the maximum depth.");

            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "CE")
                throw new InvalidCertificateException("Invalid certificate format.");

            _version = bR.ReadByte();
            switch (_version)
            {
                case FormatVersion1:
                case FormatVersion2:
                    _type = (CertificateType)bR.ReadByte();

                    _serialNumber = Encoding.UTF8.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    _issuedTo = new CertificateProfile(s);
                    _capability = (CertificateCapability)bR.ReadByte();

                    _issuedOnUTC = bR.ReadUInt64();
                    _expiresOnUTC = bR.ReadUInt64();

                    _publicKeyEncryptionAlgorithm = (AsymmetricEncryptionAlgorithm)bR.ReadByte();
                    _publicKeyXML = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadUInt16()));

                    byte rUriLen = bR.ReadByte();
                    if (rUriLen > 0)
                    {
                        string revocationUri = Encoding.UTF8.GetString(bR.ReadExactBytes(rUriLen));

                        try
                        {
                            _revocationUri = new Uri(revocationUri);
                        }
                        catch (UriFormatException ex)
                        {
                            throw new InvalidCertificateException("Invalid certificate revocation URL.", ex);
                        }
                    }

                    if (_version == FormatVersion2)
                    {
                        int digestLength = bR.ReadUInt16();
                        if ((digestLength < 1) || (digestLength > MaxIssuerDigestLength))
                            throw new InvalidCertificateException("Invalid certificate issuer digest.");

                        _issuerDigest = bR.ReadExactBytes(digestLength);
                    }

                    int signatureFlag = s.ReadByte();
                    if (signatureFlag < 0)
                        throw new EndOfStreamException();

                    if (signatureFlag == 1)
                        _issuerSignature = new Signature(s, depth + 1);
                    else if (signatureFlag != 0)
                        throw new InvalidCertificateException("Invalid certificate signature flag.");

                    break;

                default:
                    throw new InvalidCertificateException("Certificate format version not supported.");
            }
        }

        #endregion

        #region private

        static void EnsureEmailDomainsMatch(CertificateProfile issuer, CertificateProfile issuedTo, string message)
        {
            if (!issuedTo.FieldExists(CertificateProfileFlags.EmailAddress)
                || !issuer.FieldExists(CertificateProfileFlags.EmailAddress)
                || !DnsDatagram.EqualsIgnoreCaseAscii(issuer.EmailAddress.Host, issuedTo.EmailAddress.Host))
            {
                throw new CryptoException(message);
            }
        }

        internal static byte[] ComputeIssuerDigest(Certificate issuer, string hashAlgorithm)
        {
            using (MemoryStream canonical = new MemoryStream())
            {
                if (issuer != null)
                    issuer.WriteTo(canonical);

                canonical.Position = 0;

                using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgorithm))
                    return hash.ComputeHash(canonical);
            }
        }

        static bool DigestEquals(byte[] left, byte[] right)
        {
            if (ReferenceEquals(left, right))
                return true;

            if ((left == null) || (right == null) || (left.Length != right.Length))
                return false;

            return CryptographicOperations.FixedTimeEquals(left, right);
        }

        void EnsureAttachedIssuerDigestMatches(Certificate issuerCert)
        {
            // Recompute from the attached issuer (empty encoding for a self-signed certificate) before trusting it.
            byte[] recomputed = ComputeIssuerDigest(issuerCert, _issuerSignature.HashAlgorithm);

            if ((_issuerDigest == null) || !DigestEquals(_issuerDigest, recomputed))
                throw new InvalidCertificateException("Attached issuer certificate does not match the signed issuer digest.");
        }

        private void WriteCertificateTo(Stream s)
        {
            s.Write(Encoding.ASCII.GetBytes("CE"), 0, 2);
            s.WriteByte(_version);

            s.WriteByte((byte)_type);

            byte[] serialNumber = Encoding.UTF8.GetBytes(_serialNumber);
            s.WriteByte(Convert.ToByte(serialNumber.Length));
            s.Write(serialNumber, 0, serialNumber.Length);

            _issuedTo.WriteTo(s);

            s.WriteByte((byte)_capability);

            s.Write(BitConverter.GetBytes(_issuedOnUTC), 0, 8);
            s.Write(BitConverter.GetBytes(_expiresOnUTC), 0, 8);

            s.WriteByte((byte)_publicKeyEncryptionAlgorithm);

            s.Write(BitConverter.GetBytes(Convert.ToUInt16(_publicKeyXML.Length)), 0, 2);
            s.Write(Encoding.ASCII.GetBytes(_publicKeyXML), 0, _publicKeyXML.Length);

            if (_revocationUri == null)
                s.WriteByte((byte)0);
            else
            {
                byte[] buffer = Encoding.UTF8.GetBytes(_revocationUri.AbsoluteUri);
                s.WriteByte(Convert.ToByte(buffer.Length));
                s.Write(buffer, 0, buffer.Length);
            }

            if (_version >= FormatVersion2)
            {
                if ((_issuerDigest == null) || (_issuerDigest.Length < 1) || (_issuerDigest.Length > MaxIssuerDigestLength))
                    throw new InvalidCertificateException("Invalid certificate issuer digest.");

                s.Write(BitConverter.GetBytes(Convert.ToUInt16(_issuerDigest.Length)), 0, 2);
                s.Write(_issuerDigest, 0, _issuerDigest.Length);
            }
        }

        #endregion

        #region public

        public void Sign(string hashAlgo, CertificateStore signingContainer, Uri revocationUri)
        {
            Sign(hashAlgo, signingContainer.Certificate, signingContainer.PrivateKey, revocationUri);
        }

        public void Sign(string hashAlgo, Certificate signingCert, AsymmetricCryptoKey privateKey, Uri revocationUri)
        {
            switch (_type)
            {
                case CertificateType.RootCA:
                    throw new CryptoException("Cannot sign a root certificate with any other certificate. Root certificate must be self signed.");

                case CertificateType.CA:
                    switch (signingCert._type)
                    {
                        case CertificateType.CA:
                        case CertificateType.RootCA:
                            if (signingCert._capability != CertificateCapability.SignCACertificate)
                                throw new CryptoException("Signing certificate must have certificate authority (CA) signing capability.");
                            break;

                        default:
                            throw new CryptoException("Signing certificate must be root certificate or a certificate authority (CA).");
                    }
                    break;

                default:
                    switch (signingCert._capability)
                    {
                        case CertificateCapability.SignAnyUserCertificate:
                            break;

                        case CertificateCapability.SignDomainUserCertificate:
                            //check if issuer email domain matches with user email domain

                            EnsureEmailDomainsMatch(signingCert.IssuedTo, _issuedTo, "Signing certificate domain must match with user certificate email address domain.");

                            break;

                        default:
                            throw new CryptoException("Signing certificate must have user certificate signing capability.");
                    }
                    break;
            }

            ApplySignature(hashAlgo, signingCert, privateKey, revocationUri);
        }

        public void SelfSign(string hashAlgo, AsymmetricCryptoKey privateKey, Uri revocationUri)
        {
            ApplySignature(hashAlgo, null, privateKey, revocationUri);
        }

        void ApplySignature(string hashAlgo, Certificate signingCert, AsymmetricCryptoKey privateKey, Uri revocationUri)
        {
            // Snapshot first so a failed Sign (e.g. weak hash) does not leave a half-updated certificate.
            Uri previousRevocationUri = _revocationUri;
            byte previousVersion = _version;
            byte[] previousIssuerDigest = _issuerDigest;
            string previousLastHashAlgo = _lastHashAlgo;
            byte[] previousLastHash = _lastHash;
            Signature previousIssuerSignature = _issuerSignature;

            try
            {
                _revocationUri = revocationUri;
                _version = FormatVersion2;
                _issuerDigest = ComputeIssuerDigest(signingCert, hashAlgo);
                _lastHashAlgo = null;
                _lastHash = null;
                _issuerSignature = new Signature(GetHash(hashAlgo), hashAlgo, signingCert, privateKey);
            }
            catch
            {
                _revocationUri = previousRevocationUri;
                _version = previousVersion;
                _issuerDigest = previousIssuerDigest;
                _lastHashAlgo = previousLastHashAlgo;
                _lastHash = previousLastHash;
                _issuerSignature = previousIssuerSignature;
                throw;
            }
        }

        public void Verify(Certificate[] trustedRootCAs)
        {
            Verify(trustedRootCAs, allowVersion1: false);
        }

        // Version 1 does not bind the attached issuer; reject it unless the caller opts into legacy verification.
        public void Verify(Certificate[] trustedRootCAs, bool allowVersion1)
        {
            if (_issuerSignature == null)
                throw new InvalidCertificateException("Certificate is not signed.");

            if ((_version < FormatVersion2) && !allowVersion1)
                throw new InvalidCertificateException("Version 1 certificates are not accepted.");

            Certificate issuerCert = _issuerSignature.SigningCertificate;

            if ((_type != CertificateType.RootCA) && (issuerCert == null))
                throw new InvalidCertificateException("Certificate issued to '" + _issuedTo.Name + "' is missing a signing certificate.");

            HashAlgorithms.EnsureAllowedForVerification(_issuerSignature.HashAlgorithm);
            // Subject public key must meet the floor even when a strong issuer signed this certificate.
            AsymmetricCryptoKey.EnsurePublicKeyStrength(_publicKeyEncryptionAlgorithm, _publicKeyXML);
            // Enforce strength on the key that verifies the signature (root self or issuer).
            if (_type == CertificateType.RootCA)
                AsymmetricCryptoKey.EnsurePublicKeyStrength(_publicKeyEncryptionAlgorithm, _publicKeyXML);
            else if (issuerCert != null)
                AsymmetricCryptoKey.EnsurePublicKeyStrength(issuerCert._publicKeyEncryptionAlgorithm, issuerCert._publicKeyXML);

            // Version 1 covers the certificate body only. Its attached issuer cannot be bound after the fact.
            if (_version >= FormatVersion2)
                EnsureAttachedIssuerDigestMatches(issuerCert);

            #region verify signature

            switch (_type)
            {
                case CertificateType.RootCA:
                    if (!_issuerSignature.VerifyIssuerSignature(GetHash(_issuerSignature.HashAlgorithm), this))
                        throw new InvalidCertificateException("Root CA certificate issued to '" + _issuedTo.Name + "' by self has invalid signature.");
                    break;

                case CertificateType.CA:
                    if (!_issuerSignature.VerifyIssuerSignature(GetHash(_issuerSignature.HashAlgorithm), trustedRootCAs))
                        throw new InvalidCertificateException("CA certificate issued to '" + _issuedTo.Name + "' by issuer '" + issuerCert._issuedTo.Name + "' has invalid signature.");
                    break;

                default:
                    if (!_issuerSignature.VerifyIssuerSignature(GetHash(_issuerSignature.HashAlgorithm), trustedRootCAs))
                        throw new InvalidCertificateException("Certificate issued to '" + _issuedTo.Name + "' by issuer '" + issuerCert._issuedTo.Name + "' has invalid signature.");
                    break;
            }

            #endregion

            #region check capability

            switch (_type)
            {
                case CertificateType.RootCA:
                    //self
                    if (_capability != CertificateCapability.SignCACertificate)
                        throw new InvalidCertificateException("Root CA certificate can only be used to sign a CA certificate.");

                    //root ca doesnt have issuer
                    break;

                case CertificateType.CA:
                    //self
                    switch (_capability)
                    {
                        case CertificateCapability.SignCACertificate:
                        case CertificateCapability.SignAnyUserCertificate:
                        case CertificateCapability.SignDomainUserCertificate:
                            break;

                        default:
                            throw new InvalidCertificateException("CA certificates can only be used to sign a CA or user certificate.");
                    }

                    //ca issuer must have ca signing capability
                    if (issuerCert._capability != CertificateCapability.SignCACertificate)
                        throw new InvalidCertificateException("CA certificate issuer '" + issuerCert._issuedTo.Name + "' doesn't have capability to sign CA certificate.");
                    break;

                default:
                    //self
                    switch (_capability)
                    {
                        case CertificateCapability.SignCACertificate:
                        case CertificateCapability.SignAnyUserCertificate:
                        case CertificateCapability.SignDomainUserCertificate:
                            throw new InvalidCertificateException("User certificate cannot sign other certificates.");
                    }

                    //issuer
                    switch (issuerCert._capability)
                    {
                        case CertificateCapability.SignAnyUserCertificate:
                            break;

                        case CertificateCapability.SignDomainUserCertificate:
                            //check if issuer email domain matches with user email domain

                            EnsureEmailDomainsMatch(issuerCert.IssuedTo, _issuedTo, "Certificate issuer '" + issuerCert._issuedTo.Name + "' domain must match with user certificate email address domain.");

                            break;

                        default:
                            throw new InvalidCertificateException("Certificate issuer '" + issuerCert._issuedTo.Name + "' doesn't have capability to sign user certificate.");
                    }

                    break;
            }

            #endregion

            #region check if root is trusted and issued date against signer date range

            switch (_type)
            {
                case CertificateType.RootCA:
                    bool trustedRootCA = false;

                    foreach (Certificate rootCA in trustedRootCAs)
                    {
                        if (this.Equals(rootCA))
                        {
                            trustedRootCA = true;
                            break;
                        }
                    }

                    if (!trustedRootCA)
                        throw new InvalidCertificateException("Root certificate issued by '" + _issuedTo.Name + "' is not trusted.");

                    break;

                default:
                    if ((issuerCert._issuedOnUTC > _issuedOnUTC) || (_issuedOnUTC > issuerCert._expiresOnUTC))
                        throw new InvalidCertificateException("Issuer '" + issuerCert._issuedTo.Name + "' certificate was expired during signing certificate for '" + _issuedTo.Name + "'.");

                    break;
            }

            #endregion

            #region check if user cert is expired

            if (HasExpired())
                throw new InvalidCertificateException("Certificate issued to '" + _issuedTo.Name + "' has expired.");

            if ((issuerCert != null) && issuerCert.HasExpired())
                throw new InvalidCertificateException("Issuer '" + issuerCert._issuedTo.Name + "' certificate has expired.");

            #endregion
        }

        static bool IsRevocationTransportFailure(Exception ex)
        {
            return (ex is System.Net.Http.HttpRequestException) || (ex is IOException) || (ex is System.Threading.Tasks.TaskCanceledException) || (ex is TimeoutException);
        }

        /// <summary>
        /// Checks the certificate and its issuer chain against their revocation URLs. A certificate with a revocation URL is
        /// accepted only when the issuer returns a fresh signed not-revoked assertion (<see cref="RevocationGoodResponse"/>).
        /// With <paramref name="softFail"/> = false (default) any failure to obtain an authenticated answer throws
        /// <see cref="InvalidCertificateException"/>. With <paramref name="softFail"/> = true a transport failure or non-success
        /// HTTP status is treated as "not revoked" without authentication, so a network attacker who blocks the request can
        /// hide a revocation; only enable it when availability matters more than revocation guarantees.
        /// </summary>
        public void VerifyRevocationList(NetProxy proxy = null, int timeout = 10000, bool softFail = false)
        {
            bool revoked = false;
            RevocationCertificate revokeCert = null;

            if (_revocationUri != null)
            {
                try
                {
                    revoked = RevocationCertificate.IsRevoked(this, out revokeCert, proxy, timeout, softFail);
                }
                catch (InvalidCertificateException)
                {
                    throw;
                }
                catch (CryptoException)
                {
                    throw;
                }
                catch (Exception ex) when (softFail && IsRevocationTransportFailure(ex))
                {
                    //soft-fail only covers transport failures; parse, signature, and other errors are never ignored
                    revoked = false;
                }
                catch (Exception ex)
                {
                    throw new InvalidCertificateException("Failed to verify the revocation list for certificate issued to '" + _issuedTo.Name + "'.", ex);
                }
            }

            //Always walk the issuer chain even when this certificate has no revocation URI.
            if ((_issuerSignature is not null) && (_issuerSignature.SigningCertificate is not null))
                _issuerSignature.SigningCertificate.VerifyRevocationList(proxy, timeout, softFail);

            if (revoked)
                throw new InvalidCertificateException("Certificate has been revoked on " + revokeCert.RevokedOnUTC + " UTC by the certificate authority and hence is invalid.");
        }

        public bool HasExpired()
        {
            ulong currDate = Convert.ToUInt64((DateTime.UtcNow - _epoch).TotalSeconds);
            return (((currDate + 300) < _issuedOnUTC) || (currDate > _expiresOnUTC)); // 5 minute margin for clock skew; avoid accepting long-not-yet-valid certificates.
        }

        public bool IsSigned()
        {
            return (_issuerSignature != null);
        }

        public override bool Equals(object obj)
        {
            if (obj is null)
                return false;

            if (ReferenceEquals(this, obj))
                return true;

            Certificate cert = obj as Certificate;

            if (cert == null)
                return false;

            if (_version != cert._version)
                return false;

            if (_type != cert._type)
                return false;

            if (_serialNumber != cert._serialNumber)
                return false;

            if (!_issuedTo.Equals(cert._issuedTo))
                return false;

            if (_capability != cert._capability)
                return false;

            if (_issuedOnUTC != cert._issuedOnUTC)
                return false;

            if (_expiresOnUTC != cert._expiresOnUTC)
                return false;

            if (_publicKeyEncryptionAlgorithm != cert._publicKeyEncryptionAlgorithm)
                return false;

            if (_publicKeyXML != cert._publicKeyXML)
                return false;

            if (!DigestEquals(_issuerDigest, cert._issuerDigest))
                return false;

            if (_issuerSignature == cert._issuerSignature)
                return true;

            if ((_issuerSignature is null) || (cert._issuerSignature is null))
                return false;

            return _issuerSignature.Equals(cert._issuerSignature);
        }

        public override int GetHashCode()
        {
            HashCode hash = new HashCode();
            hash.Add(_version);
            hash.Add(_type);
            hash.Add(_serialNumber);
            hash.Add(_issuedTo);
            hash.Add(_capability);
            hash.Add(_issuedOnUTC);
            hash.Add(_expiresOnUTC);
            hash.Add(_publicKeyEncryptionAlgorithm);
            hash.Add(_publicKeyXML);
            if (_issuerDigest != null)
                hash.AddBytes(_issuerDigest);
            hash.Add(_issuerSignature);
            return hash.ToHashCode();
        }

        public byte[] GetHash(string hashAlgorithm)
        {
            if ((hashAlgorithm == _lastHashAlgo) && (_lastHash != null))
                return CopyBuffer(_lastHash);

            using (MemoryStream mS = new MemoryStream())
            {
                WriteCertificateTo(mS);
                mS.Position = 0;

                byte[] hashBytes;
                using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgorithm))
                    hashBytes = CopyBuffer(hash.ComputeHash(mS));

                _lastHash = hashBytes;
                _lastHashAlgo = hashAlgorithm;
                return CopyBuffer(hashBytes);
            }
        }

        static byte[] CopyBuffer(byte[] buffer)
        {
            byte[] copy = new byte[buffer.Length];
            Buffer.BlockCopy(buffer, 0, copy, 0, copy.Length);
            return copy;
        }

        public void WriteTo(Stream s)
        {
            WriteCertificateTo(s);

            if (_issuerSignature == null)
            {
                s.WriteByte((byte)0);
            }
            else
            {
                s.WriteByte((byte)1);
                _issuerSignature.WriteTo(s);
            }
        }

        #endregion

        #region properties

        public byte Version
        { get { return _version; } }

        public CertificateType Type
        { get { return _type; } }

        public string SerialNumber
        { get { return _serialNumber; } }

        public CertificateProfile IssuedTo
        { get { return _issuedTo; } }

        public CertificateCapability Capability
        { get { return _capability; } }

        public DateTime IssuedOnUTC
        { get { return _epoch.AddSeconds(_issuedOnUTC); } }

        public DateTime ExpiresOnUTC
        { get { return _epoch.AddSeconds(_expiresOnUTC); } }

        public AsymmetricEncryptionAlgorithm PublicKeyEncryptionAlgorithm
        { get { return _publicKeyEncryptionAlgorithm; } }

        public string PublicKeyXML
        { get { return _publicKeyXML; } }

        public Signature IssuerSignature
        { get { return _issuerSignature; } }

        public Uri RevocationURL
        { get { return _revocationUri; } }

        #endregion
    }
}