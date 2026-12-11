using System;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateSignRollbackTests
    {
        [Fact]
        public void FailedResignLeavesThePriorSignatureIntact()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = new Certificate(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate, new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, rootKey.GetPublicKey());
                root.SelfSign("SHA256", rootKey, null);

                Certificate issuer = new Certificate(CertificateType.CA, "issuer", new CertificateProfile("Issuer"), CertificateCapability.SignAnyUserCertificate, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2034, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, caKey.GetPublicKey());
                issuer.Sign("SHA256", root, rootKey, null);

                Certificate user = new Certificate(CertificateType.User, "user", new CertificateProfile("User"), CertificateCapability.UserAuthentication, new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, userKey.GetPublicKey());
                user.Sign("SHA256", issuer, caKey, null);
                user.Verify(new Certificate[] { root });

                Assert.Throws<CryptoException>(() => user.Sign("MD5", issuer, caKey, null));

                user.Verify(new Certificate[] { root });
                Assert.Equal("SHA256", user.IssuerSignature.HashAlgorithm);
            }
        }
    }
}
