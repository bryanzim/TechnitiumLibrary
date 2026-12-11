/*
Technitium Library
Copyright (C) 2018  Shreyas Zare (shreyas@technitium.com)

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
    public enum AsymmetricEncryptionAlgorithm : byte
    {
        Unknown = 0,
        RSA = 1,
        DSA = 2,
    }

    public sealed class AsymmetricCryptoKey : IDisposable
    {
        #region variables

        AsymmetricAlgorithm _asymAlgo;
        AsymmetricEncryptionAlgorithm _cryptoAlgo;

        #endregion

        #region constructor

        private AsymmetricCryptoKey()
        { }

        public AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm cryptoAlgo, int keySize)
        {
            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    if (keySize < MinRsaKeySizeBits)
                        throw new ArgumentOutOfRangeException(nameof(keySize), "RSA key size must be at least " + MinRsaKeySizeBits + " bits.");

                    if (keySize > MaxRsaKeySizeBits)
                        throw new ArgumentOutOfRangeException(nameof(keySize), "RSA key size must be at most " + MaxRsaKeySizeBits + " bits.");

                    RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(keySize);
                    rsa.PersistKeyInCsp = false;
                    _asymAlgo = rsa;
                    break;

                case AsymmetricEncryptionAlgorithm.DSA:
                    DSACryptoServiceProvider dsa = new DSACryptoServiceProvider(keySize);
                    dsa.PersistKeyInCsp = false;
                    _asymAlgo = dsa;
                    break;

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }

            _cryptoAlgo = cryptoAlgo;
        }

        public AsymmetricCryptoKey(Stream s)
        {
            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "AK")
                throw new CryptoException("Invalid AsymmetricCryptoKey format.");

            switch (bR.ReadByte()) //version
            {
                case 1:
                    AsymmetricEncryptionAlgorithm cryptoAlgo = (AsymmetricEncryptionAlgorithm)bR.ReadByte();
                    string privateKey = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadUInt16()));

                    switch (cryptoAlgo)
                    {
                        case AsymmetricEncryptionAlgorithm.RSA:
                            {
                                RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
                                rsa.PersistKeyInCsp = false;
                                try
                                {
                                    ImportRsaXml(rsa, privateKey);
                                    _asymAlgo = rsa;
                                }
                                catch
                                {
                                    rsa.Dispose();
                                    throw;
                                }
                            }
                            break;

                        case AsymmetricEncryptionAlgorithm.DSA:
                            {
                                DSACryptoServiceProvider dsa = new DSACryptoServiceProvider();
                                dsa.PersistKeyInCsp = false;
                                try
                                {
                                    dsa.FromXmlString(privateKey);
                                    _asymAlgo = dsa;
                                }
                                catch
                                {
                                    dsa.Dispose();
                                    throw;
                                }
                            }
                            break;

                        default:
                            throw new NotImplementedException("Feature not implemented for specified algorithm.");
                    }

                    _cryptoAlgo = cryptoAlgo;
                    break;

                default:
                    throw new CryptoException("AsymmetricCryptoKey format version not supported.");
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
                if (_asymAlgo != null)
                    _asymAlgo.Dispose();
            }

            _disposed = true;
        }

        #endregion

        #region static

        public static AsymmetricCryptoKey CreateUsing(RSAParameters parameters)
        {
            EnsureRsaPublicExponentBound(parameters.Exponent);
            EnsureRsaModulusBitsInRange(GetRsaModulusBits(parameters.Modulus));

            RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
            rsa.PersistKeyInCsp = false;
            try
            {
                rsa.ImportParameters(parameters);
                EnsureMinimumRsaKeySize(rsa);
            }
            catch
            {
                rsa.Dispose();
                throw;
            }

            AsymmetricCryptoKey obj = new AsymmetricCryptoKey();

            obj._asymAlgo = rsa;
            obj._cryptoAlgo = AsymmetricEncryptionAlgorithm.RSA;

            return obj;
        }

        static string CanonicalHashAlgorithmName(string hashAlgo)
        {
            if (hashAlgo == null)
                throw new ArgumentNullException(nameof(hashAlgo));

            switch (hashAlgo.ToUpperInvariant())
            {
                case "MD5":
                case "SYSTEM.SECURITY.CRYPTOGRAPHY.MD5":
                    return "MD5";

                case "SHA":
                case "SHA1":
                case "SHA-1":
                case "SYSTEM.SECURITY.CRYPTOGRAPHY.SHA1":
                    return "SHA1";

                case "SHA256":
                case "SHA-256":
                case "SYSTEM.SECURITY.CRYPTOGRAPHY.SHA256":
                    return "SHA256";

                case "SHA384":
                case "SHA-384":
                case "SYSTEM.SECURITY.CRYPTOGRAPHY.SHA384":
                    return "SHA384";

                case "SHA512":
                case "SHA-512":
                case "SYSTEM.SECURITY.CRYPTOGRAPHY.SHA512":
                    return "SHA512";

                default:
                    return hashAlgo;
            }
        }

        static string HashAlgorithmOid(string hashAlgo)
        {
            string oid = CryptoConfig.MapNameToOID(CanonicalHashAlgorithmName(hashAlgo));
            if (oid == null)
                throw new CryptoException("Hash algorithm not supported.");

            return oid;
        }

        static void EnsureDsaSupportsHashAlgorithm(string hashAlgo)
        {
            if (CanonicalHashAlgorithmName(hashAlgo) != "SHA1")
                throw new CryptoException("DSA signatures only support the SHA1 hash algorithm.");
        }

        static void EnsureMinimumRsaKeySize(RSACryptoServiceProvider rsa)
        {
            if (rsa.KeySize < MinRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at least " + MinRsaKeySizeBits + " bits.");
        }

        static void EnsureRsaModulusBitsInRange(int bits)
        {
            if (bits > MaxRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at most " + MaxRsaKeySizeBits + " bits.");

            if (bits < MinRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at least " + MinRsaKeySizeBits + " bits.");
        }

        static void EnsureStrongRsaHashAlgorithm(string hashAlgo)
        {
            string name = CanonicalHashAlgorithmName(hashAlgo);
            if ((name == "MD5") || (name == "SHA1"))
                throw new CryptoException("RSA signatures must not use the " + name + " hash algorithm.");
        }

        internal const int MinRsaKeySizeBits = 2048;

        // Upper bound on the RSA modulus accepted from untrusted key data; an enormous modulus makes every verify/encrypt a CPU sink.
        internal const int MaxRsaKeySizeBits = 16384;

        // Public exponents beyond 8 bytes (64 bits) are never used in practice and make every VerifyHash a modular-exponentiation CPU amp.
        // Aligned with DnssecRsaPublicKey.MaxExponentBytes.
        internal const int MaxRsaPublicExponentBytes = 8;

        internal static int GetRsaModulusBits(byte[] modulus)
        {
            if ((modulus == null) || (modulus.Length == 0))
                return 0;

            int i = 0;
            while ((i < modulus.Length) && (modulus[i] == 0))
                i++;

            if (i == modulus.Length)
                return 0;

            return ((modulus.Length - i) * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)modulus[i]) + 24;
        }

        internal static int GetRsaXmlModulusBits(string xml)
        {
            const string open = "<Modulus>";
            const string close = "</Modulus>";

            int start = xml.IndexOf(open, StringComparison.Ordinal);
            if (start < 0)
                return 0;

            start += open.Length;

            int end = xml.IndexOf(close, start, StringComparison.Ordinal);
            if (end < 0)
                return 0;

            byte[] modulus;

            try
            {
                modulus = Convert.FromBase64String(xml.Substring(start, end - start).Trim());
            }
            catch (FormatException)
            {
                return 0; //left for the XML importer to reject
            }

            return GetRsaModulusBits(modulus);
        }

        internal static byte[] GetRsaXmlExponentBytes(string xml)
        {
            const string open = "<Exponent>";
            const string close = "</Exponent>";

            int start = xml.IndexOf(open, StringComparison.Ordinal);
            if (start < 0)
                return null;

            start += open.Length;

            int end = xml.IndexOf(close, start, StringComparison.Ordinal);
            if (end < 0)
                return null;

            try
            {
                return Convert.FromBase64String(xml.Substring(start, end - start).Trim());
            }
            catch (FormatException)
            {
                return null; //left for the XML importer to reject
            }
        }

        internal static void EnsureRsaPublicExponentBound(byte[] exponent)
        {
            if (exponent is null)
                throw new CryptoException("RSA public exponent is missing.");

            int i = 0;
            while ((i < exponent.Length) && (exponent[i] == 0))
                i++;

            int significantLength = exponent.Length - i;
            if (significantLength < 1)
                throw new CryptoException("RSA public exponent must be at least 3.");

            if (significantLength > MaxRsaPublicExponentBytes)
                throw new CryptoException("RSA public exponent must be at most " + MaxRsaPublicExponentBytes + " bytes.");

            // RFC 8017 §3.1: e must be odd and at least 3.
            if ((exponent[exponent.Length - 1] & 1) == 0)
                throw new CryptoException("RSA public exponent must be odd.");

            if ((significantLength == 1) && (exponent[i] < 3))
                throw new CryptoException("RSA public exponent must be at least 3.");
        }

        internal static void ImportRsaXml(RSACryptoServiceProvider rsa, string xml)
        {
            if (xml is null)
                throw new CryptoException("RSA key is missing.");

            //check the declared modulus before handing it to the provider so an out-of-range key is rejected cheaply
            int modulusBits = GetRsaXmlModulusBits(xml);
            if (modulusBits > 0)
                EnsureRsaModulusBitsInRange(modulusBits);

            EnsureRsaPublicExponentBound(GetRsaXmlExponentBytes(xml) ?? Array.Empty<byte>());

            rsa.FromXmlString(xml);

            if (rsa.KeySize > MaxRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at most " + MaxRsaKeySizeBits + " bits.");

            EnsureMinimumRsaKeySize(rsa);
            EnsureRsaPublicExponentBound(rsa.ExportParameters(false).Exponent);
        }

        internal static void EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm cryptoAlgo, string publicKeyXml)
        {
            if (string.IsNullOrEmpty(publicKeyXml))
                throw new CryptoException("Public key is missing.");

            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    try
                    {
                        using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                        {
                            ImportRsaXml(rsa, publicKeyXml);
                            if (rsa.KeySize < MinRsaKeySizeBits)
                                throw new CryptoException("RSA public key size must be at least " + MinRsaKeySizeBits + " bits.");
                        }
                    }
                    catch (CryptographicException ex)
                    {
                        throw new CryptoException("RSA public key is invalid or too weak.", ex);
                    }
                    break;

                case AsymmetricEncryptionAlgorithm.DSA:
                    // DSA remains available for legacy verification; RSA size is the primary floor.
                    break;

                default:
                    throw new CryptoException("Asymmetric algorithm is not supported for verification.");
            }
        }

        public static byte[] Encrypt(byte[] data, AsymmetricEncryptionAlgorithm cryptoAlgo, string publicKey, bool allowLegacyPkcs1Padding = false)
        {
            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                    {
                        rsa.PersistKeyInCsp = false;
                        ImportRsaXml(rsa, publicKey);
                        EnsureMinimumRsaKeySize(rsa);
                        return RsaEncrypt(rsa, data, allowLegacyPkcs1Padding);
                    }

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        public static byte[] Decrypt(byte[] data, AsymmetricEncryptionAlgorithm cryptoAlgo, string privateKey, bool allowLegacyPkcs1Padding = false)
        {
            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                    {
                        rsa.PersistKeyInCsp = false;
                        ImportRsaXml(rsa, privateKey);
                        EnsureMinimumRsaKeySize(rsa);
                        return RsaDecrypt(rsa, data, allowLegacyPkcs1Padding);
                    }

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        static RSAEncryptionPadding SelectRsaEncryptionPadding(bool allowLegacyPkcs1Padding)
        {
            return allowLegacyPkcs1Padding ? RSAEncryptionPadding.Pkcs1 : RSAEncryptionPadding.OaepSHA256;
        }

        // RSACryptoServiceProvider only implements PKCS #1 v1.5 and OAEP-SHA-1. OAEP-SHA-256 needs the platform RSA.
        static byte[] RsaEncrypt(RSACryptoServiceProvider rsa, byte[] data, bool allowLegacyPkcs1Padding)
        {
            using (RSA modern = RSA.Create())
            {
                modern.ImportParameters(rsa.ExportParameters(false));
                return modern.Encrypt(data, SelectRsaEncryptionPadding(allowLegacyPkcs1Padding));
            }
        }

        static byte[] RsaDecrypt(RSACryptoServiceProvider rsa, byte[] data, bool allowLegacyPkcs1Padding)
        {
            using (RSA modern = RSA.Create())
            {
                modern.ImportParameters(rsa.ExportParameters(true));

                try
                {
                    return modern.Decrypt(data, SelectRsaEncryptionPadding(allowLegacyPkcs1Padding));
                }
                catch (CryptographicException)
                {
                    // Padding errors and other decrypt failures share one error so they cannot be distinguished.
                    throw new CryptoException("RSA decryption failed.");
                }
            }
        }

        public static bool Verify(Stream data, byte[] signedHash, string hashAlgo, Certificate signingCert)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgo))
            {
                return Verify(hash.ComputeHash(data), signedHash, hashAlgo, signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);
            }
        }

        public static bool Verify(byte[] hash, byte[] signedHash, string hashAlgo, Certificate signingCert)
        {
            return Verify(hash, signedHash, hashAlgo, signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);
        }

        public static bool Verify(Stream data, byte[] signedHash, string hashAlgo, AsymmetricEncryptionAlgorithm cryptoAlgo, string publicKey)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgo))
            {
                return Verify(hash.ComputeHash(data), signedHash, hashAlgo, cryptoAlgo, publicKey);
            }
        }

        public static bool Verify(byte[] hash, byte[] signedHash, string hashAlgo, AsymmetricEncryptionAlgorithm cryptoAlgo, string publicKey)
        {
            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    EnsureStrongRsaHashAlgorithm(hashAlgo);
                    using (RSACryptoServiceProvider RSA = new RSACryptoServiceProvider())
                    {
                        ImportRsaXml(RSA, publicKey);
                        EnsureMinimumRsaKeySize(RSA);

                        return RSA.VerifyHash(hash, HashAlgorithmOid(hashAlgo), signedHash);
                    }

                case AsymmetricEncryptionAlgorithm.DSA:
                    EnsureDsaSupportsHashAlgorithm(hashAlgo);

                    using (DSACryptoServiceProvider DSA = new DSACryptoServiceProvider())
                    {
                        DSA.FromXmlString(publicKey);

                        DSASignatureDeformatter DSADeformatter = new DSASignatureDeformatter(DSA);
                        DSADeformatter.SetHashAlgorithm(CanonicalHashAlgorithmName(hashAlgo));

                        return DSADeformatter.VerifySignature(hash, signedHash);
                    }

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        public static byte[] Sign(Stream data, string hashAlgo, AsymmetricEncryptionAlgorithm cryptoAlgo, string privateKey)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgo))
            {
                return Sign(hash.ComputeHash(data), hashAlgo, cryptoAlgo, privateKey);
            }
        }

        public static byte[] Sign(byte[] hash, string hashAlgo, AsymmetricEncryptionAlgorithm cryptoAlgo, string privateKey)
        {
            switch (cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    EnsureStrongRsaHashAlgorithm(hashAlgo);
                    using (RSACryptoServiceProvider RSA = new RSACryptoServiceProvider())
                    {
                        ImportRsaXml(RSA, privateKey);
                        EnsureMinimumRsaKeySize(RSA);

                        return RSA.SignHash(hash, HashAlgorithmOid(hashAlgo));
                    }

                case AsymmetricEncryptionAlgorithm.DSA:
                    EnsureDsaSupportsHashAlgorithm(hashAlgo);

                    using (DSACryptoServiceProvider DSA = new DSACryptoServiceProvider())
                    {
                        DSA.FromXmlString(privateKey);

                        DSASignatureFormatter DSAFormatter = new DSASignatureFormatter(DSA);
                        DSAFormatter.SetHashAlgorithm(CanonicalHashAlgorithmName(hashAlgo));

                        return DSAFormatter.CreateSignature(hash);
                    }

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        #endregion

        #region public

        public void WriteTo(Stream s)
        {
            s.Write(Encoding.ASCII.GetBytes("AK"), 0, 2);
            s.WriteByte((byte)1); //version
            s.WriteByte((byte)_cryptoAlgo);

            byte[] key = Encoding.ASCII.GetBytes(_asymAlgo.ToXmlString(true));
            s.Write(BitConverter.GetBytes(Convert.ToUInt16(key.Length)), 0, 2);
            s.Write(key, 0, key.Length);
        }

        public string GetPublicKey()
        {
            return _asymAlgo.ToXmlString(false);
        }

        public RSAParameters GetRSAPublicKey()
        {
            if (_cryptoAlgo != AsymmetricEncryptionAlgorithm.RSA)
                throw new CryptoException("Cannot read RSA public key: not an RSA algorithm.");

            return (_asymAlgo as RSACryptoServiceProvider).ExportParameters(false);
        }

        public AsymmetricEncryptionAlgorithm Algorithm
        { get { return _cryptoAlgo; } }

        #endregion

        #region Asymmetric Crypto Key Methods

        public byte[] Encrypt(byte[] data, bool allowLegacyPkcs1Padding = false)
        {
            switch (_cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    RSACryptoServiceProvider rsa = _asymAlgo as RSACryptoServiceProvider;
                    EnsureMinimumRsaKeySize(rsa);
                    return RsaEncrypt(rsa, data, allowLegacyPkcs1Padding);

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        public byte[] Decrypt(byte[] data, bool allowLegacyPkcs1Padding = false)
        {
            switch (_cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    RSACryptoServiceProvider rsa = _asymAlgo as RSACryptoServiceProvider;
                    EnsureMinimumRsaKeySize(rsa);
                    return RsaDecrypt(rsa, data, allowLegacyPkcs1Padding);

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        public bool Verify(Stream data, byte[] signedHash, string hashAlgo)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgo))
            {
                return Verify(hash.ComputeHash(data), signedHash, hashAlgo);
            }
        }

        public bool Verify(byte[] hash, byte[] signedHash, string hashAlgo)
        {
            switch (_cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.RSA:
                    EnsureStrongRsaHashAlgorithm(hashAlgo);
                    RSACryptoServiceProvider rsa = _asymAlgo as RSACryptoServiceProvider;
                    EnsureMinimumRsaKeySize(rsa);
                    return rsa.VerifyHash(hash, HashAlgorithmOid(hashAlgo), signedHash);

                case AsymmetricEncryptionAlgorithm.DSA:
                    EnsureDsaSupportsHashAlgorithm(hashAlgo);
                    DSASignatureDeformatter DSADeformatter = new DSASignatureDeformatter(_asymAlgo);
                    DSADeformatter.SetHashAlgorithm(CanonicalHashAlgorithmName(hashAlgo));
                    return DSADeformatter.VerifySignature(hash, signedHash);

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        public byte[] Sign(Stream data, string hashAlgo)
        {
            using (HashAlgorithm hash = HashAlgorithms.Create(hashAlgo))
            {
                return Sign(hash.ComputeHash(data), hashAlgo);
            }
        }

        public byte[] Sign(byte[] hash, string hashAlgo)
        {
            switch (_cryptoAlgo)
            {
                case AsymmetricEncryptionAlgorithm.DSA:
                    EnsureDsaSupportsHashAlgorithm(hashAlgo);
                    DSASignatureFormatter DSAFormatter = new DSASignatureFormatter(_asymAlgo);
                    DSAFormatter.SetHashAlgorithm(CanonicalHashAlgorithmName(hashAlgo));
                    return DSAFormatter.CreateSignature(hash);

                case AsymmetricEncryptionAlgorithm.RSA:
                    EnsureStrongRsaHashAlgorithm(hashAlgo);
                    RSACryptoServiceProvider rsa = _asymAlgo as RSACryptoServiceProvider;
                    EnsureMinimumRsaKeySize(rsa);
                    return rsa.SignHash(hash, HashAlgorithmOid(hashAlgo));

                default:
                    throw new NotImplementedException("Feature not implemented for specified algorithm.");
            }
        }

        #endregion
    }
}