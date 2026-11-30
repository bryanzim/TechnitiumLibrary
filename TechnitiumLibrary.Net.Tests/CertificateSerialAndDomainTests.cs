using System;
using System.IO;
using System.Net.Mail;
using System.Reflection;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateSerialAndDomainTests
    {
        const string PublicKeyXml = "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";

        [Fact]
        public void DomainSigningWithoutAnIssuerEmailThrowsInsteadOfNullReference()
        {
            Certificate issuer = Create(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignDomainUserCertificate, PublicKeyXml);
            Certificate user = Create(CertificateType.User, "user", new CertificateProfile("User", CertificateProfileType.Individual, new MailAddress("user@example.com")), CertificateCapability.UserAuthentication, PublicKeyXml);

            CryptoException error = Assert.Throws<CryptoException>(() => user.Sign("SHA256", issuer, null, null));

            Assert.Contains("domain", error.Message);
        }

        [Fact]
        public void VerifyRejectsADomainIssuerThatHasNoEmail()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey issuerKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = Create(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate, rootKey.GetPublicKey());
                root.SelfSign("SHA256", rootKey, null);

                Certificate issuer = Create(CertificateType.CA, "issuer", new CertificateProfile("Issuer"), CertificateCapability.SignDomainUserCertificate, issuerKey.GetPublicKey());
                issuer.Sign("SHA256", root, rootKey, null);

                Certificate user = Create(CertificateType.User, "user", new CertificateProfile("User", CertificateProfileType.Individual, new MailAddress("user@example.com")), CertificateCapability.UserAuthentication, issuerKey.GetPublicKey());
                Signature signature = new Signature(user.GetHash("SHA256"), "SHA256", issuer, issuerKey);
                typeof(Certificate).GetField("_issuerSignature", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(user, signature);

                // This fixture injects a v1 signature envelope; opt into legacy verify so the domain-capability check is what fails.
                CryptoException error = Assert.Throws<CryptoException>(() => user.Verify(new Certificate[] { root }, allowVersion1: true));

                Assert.Contains("domain", error.Message);
            }
        }

        [Fact]
        public void SerialNumberRoundTripsAsUtf8AndAsciiStaysByteCompatible()
        {
            byte[] ascii = WriteCertificate("ABC");
            Assert.Equal((byte)3, ascii[4]);
            Assert.Equal(Encoding.ASCII.GetBytes("ABC"), new byte[] { ascii[5], ascii[6], ascii[7] });
            Assert.Equal("ABC", ReadSerial(ascii));

            string unicode = "ünicode";
            byte[] utf8 = Encoding.UTF8.GetBytes(unicode);
            byte[] written = WriteCertificate(unicode);

            Assert.NotEqual(unicode.Length, utf8.Length);
            Assert.Equal((byte)utf8.Length, written[4]);
            Assert.Equal(utf8, Copy(written, 5, utf8.Length));
            Assert.Equal(unicode, ReadSerial(written));
        }

        [Fact]
        public void RevocationIsValidRejectsAMissingIssuerSignature()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate certificate = Create(CertificateType.User, "serial-1", new CertificateProfile("User"), CertificateCapability.UserAuthentication, key.GetPublicKey());
                RevocationCertificate revocation = new RevocationCertificate(certificate, "SHA256", key);

                Assert.Throws<InvalidCertificateException>(() => revocation.IsValid(certificate));

                using (MemoryStream stream = new MemoryStream())
                {
                    revocation.WriteTo(stream);
                    stream.Position = 0;

                    RevocationCertificate copy = new RevocationCertificate(stream);

                    Assert.Equal("serial-1", copy.SerialNumber);
                }
            }
        }

        [Fact]
        public void RevocationSerialRoundTripsAsUtf8()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                string serial = "ünicode";
                Certificate issuer = Create(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignAnyUserCertificate, key.GetPublicKey());
                Certificate user = Create(CertificateType.User, serial, new CertificateProfile("User"), CertificateCapability.UserAuthentication, key.GetPublicKey());
                user.Sign("SHA256", issuer, key, null);

                RevocationCertificate revocation = new RevocationCertificate(user, "SHA256", key);

                Assert.True(revocation.IsValid(user));

                using (MemoryStream stream = new MemoryStream())
                {
                    revocation.WriteTo(stream);
                    stream.Position = 0;

                    RevocationCertificate copy = new RevocationCertificate(stream);

                    Assert.Equal(serial, copy.SerialNumber);
                    Assert.True(copy.IsValid(user));
                }
            }
        }

        static Certificate Create(CertificateType type, string serialNumber, CertificateProfile profile, CertificateCapability capability, string publicKey)
        {
            return new Certificate(
                type,
                serialNumber,
                profile,
                capability,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                publicKey);
        }

        static byte[] WriteCertificate(string serialNumber)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                Create(CertificateType.User, serialNumber, new CertificateProfile("User"), CertificateCapability.UserAuthentication, PublicKeyXml).WriteTo(stream);
                return stream.ToArray();
            }
        }

        static string ReadSerial(byte[] raw)
        {
            using (MemoryStream stream = new MemoryStream(raw, false))
                return new Certificate(stream).SerialNumber;
        }

        static byte[] Copy(byte[] source, int offset, int count)
        {
            byte[] copy = new byte[count];
            Buffer.BlockCopy(source, offset, copy, 0, count);
            return copy;
        }
    }
}
