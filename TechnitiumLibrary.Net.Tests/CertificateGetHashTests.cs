using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateGetHashTests
    {
        [Fact]
        public void GetHashReturnsAnIndependentCopyOfTheCachedValue()
        {
            Certificate certificate = CreateCertificate();
            byte[] first = certificate.GetHash("SHA256");
            byte[] expected = (byte[])first.Clone();

            first[0] ^= 0xFF;
            byte[] second = certificate.GetHash("SHA256");

            Assert.Equal(32, second.Length);
            Assert.Equal(expected, second);
            Assert.NotSame(first, second);
            Assert.Equal(SHA256.HashData(CertificateBody(certificate)), second);
        }

        [Fact]
        public void GetHashDoesNotCacheAFailedAlgorithm()
        {
            Certificate certificate = CreateCertificate();
            byte[] good = certificate.GetHash("SHA256");

            Assert.Throws<CryptoException>(() => certificate.GetHash("MD4"));
            Assert.Throws<CryptoException>(() => certificate.GetHash("MD4"));

            byte[] again = certificate.GetHash("SHA256");
            Assert.Equal(good, again);
            Assert.NotSame(good, again);
        }

        [Fact]
        public void GetHashComputesAfterAnInitialFailure()
        {
            Certificate certificate = CreateCertificate();

            Assert.Throws<CryptoException>(() => certificate.GetHash("MD4"));
            Assert.Throws<CryptoException>(() => certificate.GetHash("MD4"));

            byte[] hash = certificate.GetHash("SHA512");

            Assert.Equal(64, hash.Length);
            Assert.Equal(SHA512.HashData(CertificateBody(certificate)), hash);
        }

        static Certificate CreateCertificate()
        {
            return new Certificate(
                CertificateType.User,
                "hash-1",
                new CertificateProfile("Hash Test"),
                CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>");
        }

        static byte[] CertificateBody(Certificate certificate)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                MethodInfo write = typeof(Certificate).GetMethod("WriteCertificateTo", BindingFlags.Instance | BindingFlags.NonPublic);
                write.Invoke(certificate, new object[] { stream });
                return stream.ToArray();
            }
        }
    }
}
