using System;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateVersion1RejectTests
    {
        [Fact]
        public void DefaultVerifyRejectsUnsignedVersion1BeforeSigning()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = new Certificate(
                    CertificateType.RootCA,
                    "root",
                    new CertificateProfile("Root"),
                    CertificateCapability.SignCACertificate,
                    new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    AsymmetricEncryptionAlgorithm.RSA,
                    key.GetPublicKey());

                Assert.Equal(1, root.Version);
                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() => root.Verify(new Certificate[] { root }));
                Assert.Contains("not signed", error.Message);
            }
        }
    }
}
