using System;
using System.Security.Cryptography;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class AsymmetricHashAliasTests
    {
        [Fact]
        public void RsaSignsAndVerifiesTheSha256HyphenAlias()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                byte[] hash = SHA256.HashData(new byte[] { 1, 2, 3, 4 });
                byte[] signature = key.Sign(hash, "SHA-256");
                string publicKey = key.GetPublicKey();

                Assert.True(key.Verify(hash, signature, "SHA-256"));
                Assert.True(AsymmetricCryptoKey.Verify(hash, signature, "sha-256", AsymmetricEncryptionAlgorithm.RSA, publicKey));
                Assert.True(key.Verify(hash, AsymmetricCryptoKey.Sign(hash, "SHA256", AsymmetricEncryptionAlgorithm.RSA, PrivateXml(key)), "SHA-256"));
            }
        }

        [Fact]
        public void DsaRejectsSha2AndStillSignsSha1()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.DSA, 1024))
            {
                byte[] sha256 = SHA256.HashData(new byte[] { 1, 2, 3, 4 });
                string publicKey = key.GetPublicKey();
                string privateKey = PrivateXml(key);

                Assert.Throws<CryptoException>(() => key.Sign(sha256, "SHA-256"));
                Assert.Throws<CryptoException>(() => key.Verify(sha256, new byte[40], "SHA256"));
                Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.Sign(sha256, "SHA-256", AsymmetricEncryptionAlgorithm.DSA, privateKey));
                Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.Verify(sha256, new byte[40], "SHA384", AsymmetricEncryptionAlgorithm.DSA, publicKey));

                byte[] sha1 = SHA1.HashData(new byte[] { 5, 6, 7, 8 });
                byte[] signature = key.Sign(sha1, "SHA1");

                Assert.True(key.Verify(sha1, signature, "SHA-1"));
                Assert.True(AsymmetricCryptoKey.Verify(sha1, signature, "SHA1", AsymmetricEncryptionAlgorithm.DSA, publicKey));
                Assert.True(key.Verify(sha1, AsymmetricCryptoKey.Sign(sha1, "SHA-1", AsymmetricEncryptionAlgorithm.DSA, privateKey), "SHA1"));
            }
        }

        static string PrivateXml(AsymmetricCryptoKey key)
        {
            AsymmetricAlgorithm algorithm = (AsymmetricAlgorithm)typeof(AsymmetricCryptoKey).GetField("_asymAlgo", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).GetValue(key);
            return algorithm.ToXmlString(true);
        }
    }
}
