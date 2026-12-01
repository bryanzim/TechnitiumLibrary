using System;
using System.IO;
using System.Net.Mail;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateIssuerBindingTests
    {
        static readonly string UserKeyXml = CreateUserKeyXml();

        static string CreateUserKeyXml()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
                return key.GetPublicKey();
        }

        [Fact]
        public void Version2RoundTripVerifies()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = Root(rootKey);
                root.SelfSign("SHA256", rootKey, null);

                Certificate issuer = Ca(caKey, "issuer", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc), CertificateCapability.SignAnyUserCertificate, null);
                issuer.Sign("SHA256", root, rootKey, null);

                Certificate user = User("user", null);
                user.Sign("SHA256", issuer, caKey, null);

                Assert.Equal(2, user.Version);
                Assert.Equal(2, user.IssuerSignature.Version);

                Certificate copy = Read(Write(user));

                copy.Verify(new Certificate[] { root });
                Assert.Equal("user", copy.SerialNumber);
                Assert.Equal("issuer", copy.IssuerSignature.SigningCertificate.SerialNumber);
                Assert.Equal(2, copy.Version);
                Assert.Equal(2, copy.IssuerSignature.Version);
            }
        }

        [Fact]
        public void SplicedIssuerWithTheSameKeyFailsVerification()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = Root(rootKey);
                root.SelfSign("SHA256", rootKey, null);

                Certificate shortLived = Ca(caKey, "short", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc), CertificateCapability.SignAnyUserCertificate, null);
                shortLived.Sign("SHA256", root, rootKey, null);

                Certificate longLived = Ca(caKey, "long", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc), CertificateCapability.SignAnyUserCertificate, null);
                longLived.Sign("SHA256", root, rootKey, null);

                Certificate user = User("user", null);
                user.Sign("SHA256", shortLived, caKey, null);

                InvalidCertificateException expired = Assert.Throws<InvalidCertificateException>(() => user.Verify(new Certificate[] { root }));
                Assert.Contains("expired", expired.Message);

                byte[] spliced = SpliceIssuer(Write(user), Write(shortLived), Write(longLived));
                Certificate attacked = Read(spliced);

                Assert.Equal("long", attacked.IssuerSignature.SigningCertificate.SerialNumber);
                Assert.Equal(2, attacked.Version);
                InvalidCertificateException mismatch = Assert.Throws<InvalidCertificateException>(() => attacked.Verify(new Certificate[] { root }));
                Assert.Contains("issuer", mismatch.Message);

                Certificate replacement = User("replacement", null);
                replacement.Sign("SHA256", longLived, caKey, null);
                Certificate roundTrip = Read(Write(replacement));
                roundTrip.Verify(new Certificate[] { root });
                Assert.Equal("long", roundTrip.IssuerSignature.SigningCertificate.SerialNumber);
            }
        }

        [Fact]
        public void SplicedCapabilityWithTheSameKeyFailsVerification()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = Root(rootKey);
                root.SelfSign("SHA256", rootKey, null);

                Certificate domainIssuer = Ca(
                    caKey,
                    "domain",
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    CertificateCapability.SignDomainUserCertificate,
                    new MailAddress("admin@example.com"));
                domainIssuer.Sign("SHA256", root, rootKey, null);

                Certificate anyIssuer = Ca(
                    caKey,
                    "any",
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    CertificateCapability.SignAnyUserCertificate,
                    null);
                anyIssuer.Sign("SHA256", root, rootKey, null);

                Certificate user = User("user", new MailAddress("user@example.com"));
                user.Sign("SHA256", domainIssuer, caKey, null);
                user.Verify(new Certificate[] { root });

                byte[] spliced = SpliceIssuer(Write(user), Write(domainIssuer), Write(anyIssuer));
                Certificate attacked = Read(spliced);

                Assert.Equal(CertificateCapability.SignAnyUserCertificate, attacked.IssuerSignature.SigningCertificate.Capability);
                Assert.Throws<InvalidCertificateException>(() => attacked.Verify(new Certificate[] { root }));
            }
        }

        [Fact]
        public void Version1ExpiredIssuerStillFailsClosed()
        {
            using (AsymmetricCryptoKey rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey caKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = Root(rootKey);
                root.SelfSign("SHA256", rootKey, null);

                Certificate expired = Ca(caKey, "expired", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc), CertificateCapability.SignAnyUserCertificate, null);
                expired.Sign("SHA256", root, rootKey, null);

                Certificate user = User("legacy", null);
                byte[] unsigned = Write(user);
                byte[] signature = SignatureVersion1(caKey.Sign(user.GetHash("SHA256"), "SHA256"), Write(expired));
                Certificate legacy = Read(Embed(unsigned, signature));

                Assert.Equal(1, legacy.Version);
                Assert.Equal(1, legacy.IssuerSignature.Version);
                Assert.Equal("expired", legacy.IssuerSignature.SigningCertificate.SerialNumber);

                InvalidCertificateException rejected = Assert.Throws<InvalidCertificateException>(() => legacy.Verify(new Certificate[] { root }));
                Assert.Contains("Version 1", rejected.Message);

                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() => legacy.Verify(new Certificate[] { root }, allowVersion1: true));
                Assert.Contains("expired", error.Message);
            }
        }

        static Certificate Root(AsymmetricCryptoKey key)
        {
            return new Certificate(
                CertificateType.RootCA,
                "root",
                new CertificateProfile("Root"),
                CertificateCapability.SignCACertificate,
                new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                key.GetPublicKey());
        }

        static Certificate Ca(AsymmetricCryptoKey key, string serialNumber, DateTime issuedOnUtc, DateTime expiresOnUtc, CertificateCapability capability, MailAddress email)
        {
            CertificateProfile profile = email == null
                ? new CertificateProfile(serialNumber)
                : new CertificateProfile(serialNumber, CertificateProfileType.Organization, email);

            return new Certificate(
                CertificateType.CA,
                serialNumber,
                profile,
                capability,
                issuedOnUtc,
                expiresOnUtc,
                AsymmetricEncryptionAlgorithm.RSA,
                key.GetPublicKey());
        }

        static Certificate User(string serialNumber, MailAddress email)
        {
            CertificateProfile profile = email == null
                ? new CertificateProfile("User")
                : new CertificateProfile("User", CertificateProfileType.Individual, email);

            return new Certificate(
                CertificateType.User,
                serialNumber,
                profile,
                CertificateCapability.UserAuthentication,
                new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                UserKeyXml);
        }

        static byte[] SpliceIssuer(byte[] signedCertificate, byte[] originalIssuer, byte[] replacementIssuer)
        {
            if (!EndsWith(signedCertificate, originalIssuer))
                throw new InvalidOperationException("Issuer encoding is not a suffix of the signed certificate.");

            int prefix = signedCertificate.Length - originalIssuer.Length;
            byte[] spliced = new byte[prefix + replacementIssuer.Length];
            Buffer.BlockCopy(signedCertificate, 0, spliced, 0, prefix);
            Buffer.BlockCopy(replacementIssuer, 0, spliced, prefix, replacementIssuer.Length);
            return spliced;
        }

        static bool EndsWith(byte[] value, byte[] suffix)
        {
            if (suffix.Length > value.Length)
                return false;

            int offset = value.Length - suffix.Length;
            for (int i = 0; i < suffix.Length; i++)
            {
                if (value[offset + i] != suffix[i])
                    return false;
            }

            return true;
        }

        static byte[] Embed(byte[] unsignedCertificate, byte[] signature)
        {
            if (unsignedCertificate[unsignedCertificate.Length - 1] != 0)
                throw new InvalidOperationException("Expected an unsigned certificate.");

            byte[] wrapped = new byte[unsignedCertificate.Length + signature.Length];
            Buffer.BlockCopy(unsignedCertificate, 0, wrapped, 0, unsignedCertificate.Length);
            wrapped[unsignedCertificate.Length - 1] = 1;
            Buffer.BlockCopy(signature, 0, wrapped, unsignedCertificate.Length, signature.Length);
            return wrapped;
        }

        static byte[] SignatureVersion1(byte[] signedHash, byte[] issuer)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                BinaryWriter writer = new BinaryWriter(stream);
                writer.Write(Encoding.ASCII.GetBytes("SN"));
                writer.Write((byte)1);
                writer.Write((ushort)signedHash.Length);
                writer.Write(signedHash);
                byte[] hashAlgorithm = Encoding.ASCII.GetBytes("SHA256");
                writer.Write((byte)hashAlgorithm.Length);
                writer.Write(hashAlgorithm);
                writer.Write((byte)AsymmetricEncryptionAlgorithm.RSA);
                writer.Write((byte)1);
                writer.Write(issuer);
                writer.Flush();
                return stream.ToArray();
            }
        }

        static byte[] Write(Certificate certificate)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                certificate.WriteTo(stream);
                return stream.ToArray();
            }
        }

        static Certificate Read(byte[] raw)
        {
            using (MemoryStream stream = new MemoryStream(raw, false))
                return new Certificate(stream);
        }
    }
}
