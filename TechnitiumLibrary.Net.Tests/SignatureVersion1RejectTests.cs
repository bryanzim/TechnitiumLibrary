using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SignatureVersion1RejectTests : IDisposable
    {
        static readonly byte[] Document = Encoding.UTF8.GetBytes("document body");
        static readonly byte[] Hash = SHA256.HashData(Document);

        readonly AsymmetricCryptoKey _rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
        readonly AsymmetricCryptoKey _caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
        readonly AsymmetricCryptoKey _userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
        readonly Certificate[] _roots;
        readonly Certificate _user;

        public SignatureVersion1RejectTests()
        {
            Certificate root = new Certificate(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate,
                new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _rootKey.GetPublicKey());
            root.SelfSign("SHA256", _rootKey, null);

            Certificate ca = new Certificate(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignAnyUserCertificate,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2039, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _caKey.GetPublicKey());
            ca.Sign("SHA256", root, _rootKey, null);

            _user = new Certificate(CertificateType.User, "user", new CertificateProfile("User"), CertificateCapability.SignDocument,
                new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2038, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _userKey.GetPublicKey());
            _user.Sign("SHA256", ca, _caKey, null);

            _roots = new[] { root };
        }

        public void Dispose()
        {
            _rootKey.Dispose();
            _caKey.Dispose();
            _userKey.Dispose();
        }

        [Fact]
        public void Version2SignaturesVerifyByDefault()
        {
            Signature signature = new Signature(Hash, "SHA256", _user, _userKey);

            Assert.Equal(2, ReadVersion(signature));
            Assert.True(signature.Verify(Hash, _roots));
            Assert.True(signature.Verify(Hash, _roots, allowVersion1: false));
            Assert.True(signature.Verify(Hash, _user, CertificateCapability.SignDocument));
        }

        [Fact]
        public void Version1SignaturesAreRejectedByDefault()
        {
            Signature v1 = CreateVersion1();

            Assert.Equal(1, ReadVersion(v1));

            Assert.Throws<InvalidCertificateException>(() => v1.Verify(Hash, _roots));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(new MemoryStream(Document), _roots));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(Hash, _user));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(Hash, _roots, CertificateCapability.SignDocument));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(new MemoryStream(Document), _roots, CertificateCapability.SignDocument));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(Hash, _user, CertificateCapability.SignDocument));
            Assert.Throws<InvalidCertificateException>(() => v1.Verify(Hash, _roots, allowVersion1: false));
        }

        [Fact]
        public void Version1SignaturesVerifyWhenTheCallerOptsIn()
        {
            Signature v1 = CreateVersion1();

            Assert.True(v1.Verify(Hash, _roots, allowVersion1: true));
            Assert.True(v1.Verify(new MemoryStream(Document), _roots, allowVersion1: true));
            Assert.True(v1.Verify(Hash, _user, allowVersion1: true));
            Assert.True(v1.Verify(Hash, _roots, CertificateCapability.SignDocument, allowVersion1: true));
            Assert.True(v1.Verify(new MemoryStream(Document), _roots, CertificateCapability.SignDocument, allowVersion1: true));
            Assert.True(v1.Verify(Hash, _user, CertificateCapability.SignDocument, allowVersion1: true));

            byte[] other = SHA256.HashData(Encoding.UTF8.GetBytes("other"));
            Assert.False(v1.Verify(other, _roots, allowVersion1: true));
        }

        [Fact]
        public void IssuerSignaturePathIsNotGatedBySignatureVersion()
        {
            Signature v1 = CreateVersion1();

            // Certificate.Verify gates legacy certificates itself; the internal issuer path must keep working for them.
            Assert.True(v1.VerifyIssuerSignature(Hash, _user));
            Assert.True(v1.VerifyIssuerSignature(Hash, _roots));
        }

        Signature CreateVersion1()
        {
            // Version 1 signs the hash itself, with no issuer binding.
            byte[] signedHash = _userKey.Sign(Hash, "SHA256");

            using (MemoryStream stream = new MemoryStream())
            {
                stream.Write(Encoding.ASCII.GetBytes("SN"));
                stream.WriteByte(1);
                stream.Write(BitConverter.GetBytes((ushort)signedHash.Length));
                stream.Write(signedHash);
                stream.WriteByte((byte)"SHA256".Length);
                stream.Write(Encoding.ASCII.GetBytes("SHA256"));
                stream.WriteByte((byte)AsymmetricEncryptionAlgorithm.RSA);
                stream.WriteByte(1);
                _user.WriteTo(stream);

                stream.Position = 0;
                return new Signature(stream);
            }
        }

        static int ReadVersion(Signature signature)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                signature.WriteTo(stream);
                return stream.ToArray()[2];
            }
        }
    }
}
