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
            using (AsymmetricCryptoKey tiny = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 512))
            {
                Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm.RSA, tiny.GetPublicKey()));
            }
        }
    }
}
