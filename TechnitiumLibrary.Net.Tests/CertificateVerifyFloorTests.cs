using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateVerifyFloorTests
    {
        [Theory]
        [InlineData("MD5")]
        [InlineData("SHA1")]
        [InlineData("SHA-1")]
        public void WeakHashAlgorithmsAreRejectedForVerification(string algorithm)
        {
            Assert.Throws<CryptoException>(() => HashAlgorithms.EnsureAllowedForVerification(algorithm));
        }

        [Fact]
        public void Sha256IsAllowedForVerification()
        {
            HashAlgorithms.EnsureAllowedForVerification("SHA256");
        }

        [Fact]
        public void TinyRsaPublicKeysAreRejected()
        {
            using (RSACryptoServiceProvider tiny = new RSACryptoServiceProvider(512))
            {
                tiny.PersistKeyInCsp = false;
                Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm.RSA, tiny.ToXmlString(false)));
            }
        }

        [Theory]
        [InlineData(512)]
        [InlineData(1024)]
        [InlineData(2047)]
        public void ConstructorRejectsRsaKeySizeBelow2048(int keySize)
        {
            ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(() => new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, keySize));

            Assert.Contains("2048", error.Message);
        }

        [Fact]
        public void CreateUsingAndStreamImportRejectRsaKeysBelow2048()
        {
            using (RSACryptoServiceProvider weak = new RSACryptoServiceProvider(1024))
            {
                weak.PersistKeyInCsp = false;

                CryptoException created = Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.CreateUsing(weak.ExportParameters(true)));
                Assert.Contains("at least", created.Message);

                CryptoException imported = Assert.Throws<CryptoException>(() => new AsymmetricCryptoKey(new MemoryStream(PrivateKeyFile(weak.ToXmlString(true)))));
                Assert.Contains("at least", imported.Message);
            }
        }

        [Theory]
        [InlineData("MD5")]
        [InlineData("SHA1")]
        [InlineData("SHA-1")]
        public void InstanceSignAndVerifyRejectWeakRsaHashes(string hashAlgorithm)
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                byte[] hash = new byte[32];

                CryptoException sign = Assert.Throws<CryptoException>(() => key.Sign(hash, hashAlgorithm));
                CryptoException verify = Assert.Throws<CryptoException>(() => key.Verify(hash, new byte[32], hashAlgorithm));

                Assert.Contains(hashAlgorithm == "MD5" ? "MD5" : "SHA1", sign.Message);
                Assert.Contains(hashAlgorithm == "MD5" ? "MD5" : "SHA1", verify.Message);
            }
        }

        [Fact]
        public void VerifyRejectsWeakEndEntitySignedByAStrongIssuer()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (RSACryptoServiceProvider weak = new RSACryptoServiceProvider(1024))
            {
                weak.PersistKeyInCsp = false;

                Certificate root = CertificateOf(CertificateType.RootCA, "root", CertificateCapability.SignCACertificate, rootKey.GetPublicKey(), new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                root.SelfSign("SHA256", rootKey, null);

                Certificate issuer = CertificateOf(CertificateType.CA, "issuer", CertificateCapability.SignAnyUserCertificate, caKey.GetPublicKey(), new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2034, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                issuer.Sign("SHA256", root, rootKey, null);

                Certificate strongUser = CertificateOf(CertificateType.User, "strong", CertificateCapability.UserAuthentication, userKey.GetPublicKey(), new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                strongUser.Sign("SHA256", issuer, caKey, null);
                strongUser.Verify(new Certificate[] { root });

                Certificate weakUser = CertificateOf(CertificateType.User, "weak", CertificateCapability.UserAuthentication, weak.ToXmlString(false), new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                weakUser.Sign("SHA256", issuer, caKey, null);

                CryptoException error = Assert.Throws<CryptoException>(() => weakUser.Verify(new Certificate[] { root }));
                Assert.Contains("at least", error.Message);
            }
        }

        static Certificate CertificateOf(CertificateType type, string serialNumber, CertificateCapability capability, string publicKeyXml, DateTime issuedOnUtc, DateTime expiresOnUtc)
        {
            return new Certificate(type, serialNumber, new CertificateProfile(serialNumber), capability, issuedOnUtc, expiresOnUtc, AsymmetricEncryptionAlgorithm.RSA, publicKeyXml);
        }

        static byte[] PrivateKeyFile(string xml)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(ms);
                bW.Write(Encoding.ASCII.GetBytes("AK"));
                bW.Write((byte)1);
                bW.Write((byte)AsymmetricEncryptionAlgorithm.RSA);
                byte[] buffer = Encoding.ASCII.GetBytes(xml);
                bW.Write((ushort)buffer.Length);
                bW.Write(buffer);
                bW.Flush();

                return ms.ToArray();
            }
        }
    }
}
