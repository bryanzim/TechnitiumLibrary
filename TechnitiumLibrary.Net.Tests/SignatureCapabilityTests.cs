using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SignatureCapabilityTests
    {
        static readonly byte[] Document = Encoding.UTF8.GetBytes("document body");

        [Fact]
        public void SignDocumentCertificateVerifiesAsDocumentSignature()
        {
            using (Fixture f = new Fixture(CertificateCapability.SignDocument))
            {
                Signature signature = f.Sign();

                Assert.True(signature.Verify(f.Hash, f.Roots));
                Assert.True(signature.Verify(f.Hash, f.Roots, CertificateCapability.SignDocument));
                Assert.True(signature.Verify(f.Hash, f.User, CertificateCapability.SignDocument));
                Assert.True(signature.Verify(new MemoryStream(Document), f.Roots, CertificateCapability.SignDocument));
            }
        }

        [Fact]
        public void UserAuthenticationCertificateCannotVerifyAsDocumentSignature()
        {
            using (Fixture f = new Fixture(CertificateCapability.UserAuthentication))
            {
                Signature signature = f.Sign();

                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.Roots, CertificateCapability.SignDocument));
                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.User, CertificateCapability.SignDocument));
                Assert.Throws<InvalidCertificateException>(() => signature.Verify(new MemoryStream(Document), f.Roots, CertificateCapability.SignDocument));
            }
        }

        [Fact]
        public void DefaultOverloadsRejectAuthenticationOnlyCertificates()
        {
            using (Fixture f = new Fixture(CertificateCapability.UserAuthentication))
            {
                Signature signature = f.Sign();

                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.Roots));
                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.User));
                Assert.Throws<InvalidCertificateException>(() => signature.Verify(new MemoryStream(Document), f.Roots));
            }
        }

        [Fact]
        public void NoneCapabilityCertificateIsRejectedByDefault()
        {
            using (Fixture f = new Fixture(CertificateCapability.None))
            {
                Signature signature = f.Sign();

                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.User));
            }
        }

        [Fact]
        public void RequiredCapabilityMustMatchExactly()
        {
            using (Fixture f = new Fixture(CertificateCapability.SignDocument))
            {
                Signature signature = f.Sign();

                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.Roots, CertificateCapability.UserAuthentication));
                Assert.Throws<InvalidCertificateException>(() => signature.Verify(f.Hash, f.User, CertificateCapability.SignCACertificate));
            }
        }

        [Fact]
        public void TamperedHashStillFailsWithCorrectCapability()
        {
            using (Fixture f = new Fixture(CertificateCapability.SignDocument))
            {
                Signature signature = f.Sign();
                byte[] other = SHA256.HashData(Encoding.UTF8.GetBytes("other"));

                Assert.False(signature.Verify(other, f.Roots, CertificateCapability.SignDocument));
                Assert.False(signature.Verify(other, f.User, CertificateCapability.SignDocument));
            }
        }

        [Fact]
        public void CertificateChainVerificationIsUnaffected()
        {
            using (Fixture f = new Fixture(CertificateCapability.UserAuthentication))
            {
                f.User.Verify(f.Roots);
                Assert.True(f.User.IssuerSignature.VerifyIssuerSignature(f.User.GetHash("SHA256"), f.Roots));
            }
        }

        sealed class Fixture : IDisposable
        {
            readonly AsymmetricCryptoKey _rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);

            public Certificate[] Roots { get; }
            public Certificate User { get; }
            public byte[] Hash { get; } = SHA256.HashData(Document);

            public Fixture(CertificateCapability userCapability)
            {
                Certificate root = new Certificate(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate,
                    new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _rootKey.GetPublicKey());
                root.SelfSign("SHA256", _rootKey, null);

                Certificate ca = new Certificate(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignAnyUserCertificate,
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2039, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _caKey.GetPublicKey());
                ca.Sign("SHA256", root, _rootKey, null);

                User = new Certificate(CertificateType.User, "user", new CertificateProfile("User"), userCapability,
                    new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2038, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _userKey.GetPublicKey());
                User.Sign("SHA256", ca, _caKey, null);

                Roots = new[] { root };
            }

            public Signature Sign()
            {
                return new Signature(Hash, "SHA256", User, _userKey);
            }

            public void Dispose()
            {
                _rootKey.Dispose();
                _caKey.Dispose();
                _userKey.Dispose();
            }
        }
    }
}
