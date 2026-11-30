using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SignatureDefaultCapabilityTests
    {
        static readonly byte[] Document = Encoding.UTF8.GetBytes("document body");

        [Fact]
        public void DefaultVerifyRequiresSignDocument()
        {
            using (Fixture f = new Fixture())
            {
                Signature viaCa = f.SignWithCa();

                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Roots));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(new MemoryStream(Document), f.Roots));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Ca));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Roots, allowVersion1: false));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Ca, allowVersion1: true));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Roots, SignatureVerifyOptions.None));
                Assert.Throws<InvalidCertificateException>(() => viaCa.Verify(f.Hash, f.Roots, SignatureVerifyOptions.AllowVersion1));

                Signature viaDocument = f.SignWithDocumentCertificate();

                Assert.True(viaDocument.Verify(f.Hash, f.Roots));
                Assert.True(viaDocument.Verify(new MemoryStream(Document), f.Roots));
                Assert.True(viaDocument.Verify(f.Hash, f.DocumentCertificate));
            }
        }

        [Fact]
        public void BroaderSigningCapabilitiesAreAnExplicitOptIn()
        {
            using (Fixture f = new Fixture())
            {
                Signature viaCa = f.SignWithCa();

                Assert.True(viaCa.Verify(f.Hash, f.Roots, SignatureVerifyOptions.AllowAnySigningCapability));
                Assert.True(viaCa.Verify(new MemoryStream(Document), f.Roots, SignatureVerifyOptions.AllowAnySigningCapability));
                Assert.True(viaCa.Verify(f.Hash, f.Ca, SignatureVerifyOptions.AllowAnySigningCapability));

                //the exact-capability overload remains available for other purposes
                Assert.True(viaCa.Verify(f.Hash, f.Roots, CertificateCapability.SignAnyUserCertificate));
            }
        }

        [Fact]
        public void TheOptInStillRejectsNonSigningCapabilities()
        {
            using (Fixture f = new Fixture())
            {
                Signature viaAuth = f.SignWithAuthenticationCertificate();

                Assert.Throws<InvalidCertificateException>(() => viaAuth.Verify(f.Hash, f.Roots, SignatureVerifyOptions.AllowAnySigningCapability));
                Assert.Throws<InvalidCertificateException>(() => viaAuth.Verify(f.Hash, f.AuthenticationCertificate, SignatureVerifyOptions.AllowAnySigningCapability));
            }
        }

        [Fact]
        public void TamperedHashStillFailsUnderTheOptIn()
        {
            using (Fixture f = new Fixture())
            {
                Signature viaCa = f.SignWithCa();
                byte[] other = SHA256.HashData(Encoding.UTF8.GetBytes("other"));

                Assert.False(viaCa.Verify(other, f.Roots, SignatureVerifyOptions.AllowAnySigningCapability));
            }
        }

        sealed class Fixture : IDisposable
        {
            readonly AsymmetricCryptoKey _rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _documentKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _authKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);

            public Certificate[] Roots { get; }
            public Certificate Ca { get; }
            public Certificate DocumentCertificate { get; }
            public Certificate AuthenticationCertificate { get; }
            public byte[] Hash { get; } = SHA256.HashData(Document);

            public Fixture()
            {
                Certificate root = new Certificate(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate,
                    new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _rootKey.GetPublicKey());
                root.SelfSign("SHA256", _rootKey, null);

                Ca = new Certificate(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignAnyUserCertificate,
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2039, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _caKey.GetPublicKey());
                Ca.Sign("SHA256", root, _rootKey, null);

                DocumentCertificate = Issue("doc", CertificateCapability.SignDocument, _documentKey);
                AuthenticationCertificate = Issue("auth", CertificateCapability.UserAuthentication, _authKey);

                Roots = new[] { root };
            }

            Certificate Issue(string name, CertificateCapability capability, AsymmetricCryptoKey key)
            {
                Certificate user = new Certificate(CertificateType.User, name, new CertificateProfile(name), capability,
                    new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2038, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, key.GetPublicKey());
                user.Sign("SHA256", Ca, _caKey, null);
                return user;
            }

            public Signature SignWithCa() => new Signature(Hash, "SHA256", Ca, _caKey);

            public Signature SignWithDocumentCertificate() => new Signature(Hash, "SHA256", DocumentCertificate, _documentKey);

            public Signature SignWithAuthenticationCertificate() => new Signature(Hash, "SHA256", AuthenticationCertificate, _authKey);

            public void Dispose()
            {
                _rootKey.Dispose();
                _caKey.Dispose();
                _documentKey.Dispose();
                _authKey.Dispose();
            }
        }
    }
}
