using System;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CryptoContainerSetPasswordTests
    {
        [Fact]
        public void SetPasswordRejectsWeakAlgorithmsAndEmptyPasswords()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate cert = new Certificate(
                    CertificateType.RootCA,
                    "root",
                    new CertificateProfile("Root"),
                    CertificateCapability.SignCACertificate,
                    new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    AsymmetricEncryptionAlgorithm.RSA,
                    key.GetPublicKey());
                cert.SelfSign("SHA256", key, null);

                using (CertificateStore store = new CertificateStore(cert, key))
                {
                    Assert.Throws<ArgumentException>(() => store.SetPassword(SymmetricEncryptionAlgorithm.DES, 64, "password"));
                    Assert.Throws<ArgumentException>(() => store.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 256, ""));
                    Assert.Throws<ArgumentException>(() => store.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 256, null));
                    Assert.Throws<ArgumentOutOfRangeException>(() => store.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 64, "password"));

                    store.SetPassword(SymmetricEncryptionAlgorithm.Rijndael, 256, "password");
                }
            }
        }
    }
}
