using System;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RsaOaepEncryptionTests
    {
        [Fact]
        public void EncryptDefaultsToOaepSha256()
        {
            using (RSA rsa = RSA.Create(2048))
            using (AsymmetricCryptoKey key = AsymmetricCryptoKey.CreateUsing(rsa.ExportParameters(true)))
            {
                byte[] plain = Encoding.UTF8.GetBytes("oaep-sha256");
                byte[] cipher = key.Encrypt(plain);

                Assert.Equal(plain, rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256));
                Assert.Equal(plain, key.Decrypt(cipher));
                Assert.Throws<CryptographicException>(() => rsa.Decrypt(cipher, RSAEncryptionPadding.Pkcs1));
                Assert.Throws<CryptographicException>(() => rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA1));
            }
        }

        [Fact]
        public void LegacyPkcs1PaddingRequiresAnExplicitFlag()
        {
            using (RSA rsa = RSA.Create(2048))
            using (AsymmetricCryptoKey key = AsymmetricCryptoKey.CreateUsing(rsa.ExportParameters(true)))
            {
                byte[] plain = Encoding.UTF8.GetBytes("legacy-pkcs1");
                byte[] legacy = key.Encrypt(plain, allowLegacyPkcs1Padding: true);

                Assert.Equal(plain, rsa.Decrypt(legacy, RSAEncryptionPadding.Pkcs1));
                Assert.Equal(plain, key.Decrypt(legacy, allowLegacyPkcs1Padding: true));
                Assert.Throws<CryptographicException>(() => rsa.Decrypt(legacy, RSAEncryptionPadding.OaepSHA256));

                CryptoException rejected = Assert.Throws<CryptoException>(() => key.Decrypt(legacy));
                Assert.Equal("RSA decryption failed.", rejected.Message);
                Assert.Null(rejected.InnerException);
            }
        }

        [Fact]
        public void DecryptFailuresShareOneError()
        {
            using (RSA rsa = RSA.Create(2048))
            using (AsymmetricCryptoKey key = AsymmetricCryptoKey.CreateUsing(rsa.ExportParameters(true)))
            {
                byte[] plain = Encoding.UTF8.GetBytes("do-not-distinguish");
                byte[] cipher = key.Encrypt(plain);
                byte[] broken = (byte[])cipher.Clone();
                for (int i = 0; i < broken.Length; i++)
                    broken[i] ^= 0xA5;

                byte[] legacy = key.Encrypt(plain, allowLegacyPkcs1Padding: true);

                CryptoException corrupted = Assert.Throws<CryptoException>(() => key.Decrypt(broken));
                CryptoException wrongPadding = Assert.Throws<CryptoException>(() => key.Decrypt(legacy));

                Assert.Equal("RSA decryption failed.", corrupted.Message);
                Assert.Equal(corrupted.Message, wrongPadding.Message);
                Assert.Null(corrupted.InnerException);
                Assert.Null(wrongPadding.InnerException);
            }
        }

        [Fact]
        public void StaticEncryptAndDecryptDefaultToOaepSha256()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string publicKey = rsa.ToXmlString(false);
                string privateKey = rsa.ToXmlString(true);
                byte[] plain = Encoding.UTF8.GetBytes("static-oaep");

                byte[] cipher = AsymmetricCryptoKey.Encrypt(plain, AsymmetricEncryptionAlgorithm.RSA, publicKey);
                Assert.Equal(plain, rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256));
                Assert.Equal(plain, AsymmetricCryptoKey.Decrypt(cipher, AsymmetricEncryptionAlgorithm.RSA, privateKey));

                byte[] legacy = AsymmetricCryptoKey.Encrypt(plain, AsymmetricEncryptionAlgorithm.RSA, publicKey, allowLegacyPkcs1Padding: true);
                Assert.Equal(plain, AsymmetricCryptoKey.Decrypt(legacy, AsymmetricEncryptionAlgorithm.RSA, privateKey, allowLegacyPkcs1Padding: true));
                CryptoException rejected = Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.Decrypt(legacy, AsymmetricEncryptionAlgorithm.RSA, privateKey));
                Assert.Equal("RSA decryption failed.", rejected.Message);
            }
        }
    }
}
