using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateNestingTests
    {
        [Fact]
        public void UnsignedCertificateRoundTrips()
        {
            Certificate certificate = CreateCertificate(CertificateType.User, "user");

            using (MemoryStream stream = new MemoryStream())
            {
                certificate.WriteTo(stream);
                stream.Position = 0;

                Certificate copy = new Certificate(stream);

                Assert.Equal("user", copy.SerialNumber);
                Assert.False(copy.IsSigned());
            }
        }

        [Fact]
        public void OneLevelOfNestingParses()
        {
            byte[] nested = EmbedSignature(CertificateBytes("outer"), CertificateBytes("inner"));

            using (MemoryStream stream = new MemoryStream(nested, false))
            {
                Certificate certificate = new Certificate(stream);

                Assert.Equal("outer", certificate.SerialNumber);
                Assert.NotNull(certificate.IssuerSignature);
                Assert.Equal("inner", certificate.IssuerSignature.SigningCertificate.SerialNumber);
                Assert.False(certificate.IssuerSignature.SigningCertificate.IsSigned());
            }
        }

        [Fact]
        public void NestingAtTheDepthLimitParses()
        {
            byte[] nested = Nest(4);

            using (MemoryStream stream = new MemoryStream(nested, false))
            {
                Certificate certificate = new Certificate(stream);

                Assert.Equal("level3", certificate.SerialNumber);
            }
        }

        [Fact]
        public void NestingPastTheDepthLimitThrows()
        {
            byte[] nested = Nest(5);

            using (MemoryStream stream = new MemoryStream(nested, false))
            {
                Assert.Throws<InvalidCertificateException>(() => new Certificate(stream));
            }
        }

        [Fact]
        public void VeryDeepNestingThrowsInsteadOfOverflowing()
        {
            byte[] nested = Nest(30);

            using (MemoryStream stream = new MemoryStream(nested, false))
            {
                Assert.Throws<InvalidCertificateException>(() => new Certificate(stream));
            }
        }

        [Fact]
        public void VerifyOnAnUnsignedCertificateThrows()
        {
            Certificate certificate = CreateCertificate(CertificateType.User, "unsigned");

            Assert.False(certificate.IsSigned());
            Assert.Throws<InvalidCertificateException>(() => certificate.Verify(new Certificate[0]));
        }

        [Fact]
        public void VerifyOnAnUnsignedRootCertificateThrows()
        {
            Certificate certificate = CreateCertificate(CertificateType.RootCA, "root");

            Assert.Throws<InvalidCertificateException>(() => certificate.Verify(new Certificate[] { certificate }));
        }

        [Fact]
        public void VerifyWithoutASigningCertificateThrows()
        {
            byte[] nested = EmbedSignature(CertificateBytes("user"), null);
            Certificate certificate;

            using (MemoryStream stream = new MemoryStream(nested, false))
                certificate = new Certificate(stream);

            Assert.True(certificate.IsSigned());
            Assert.Null(certificate.IssuerSignature.SigningCertificate);
            Assert.Throws<InvalidCertificateException>(() => certificate.Verify(new Certificate[0]));
            Assert.Throws<InvalidCertificateException>(() => certificate.IssuerSignature.Verify(new byte[] { 1, 2, 3 }, new Certificate[0]));
            Assert.Throws<InvalidCertificateException>(() => certificate.IssuerSignature.Verify(new byte[] { 1, 2, 3 }, (Certificate)null));
        }

        static byte[] Nest(int wraps)
        {
            byte[] current = CertificateBytes("inner");

            for (int i = 0; i < wraps; i++)
                current = EmbedSignature(CertificateBytes("level" + i), current);

            return current;
        }

        static byte[] EmbedSignature(byte[] unsignedCertificate, byte[] embeddedCertificate)
        {
            if (unsignedCertificate[unsignedCertificate.Length - 1] != 0)
                throw new InvalidOperationException("Expected an unsigned certificate.");

            byte[] signature = SignatureBytes(embeddedCertificate);
            byte[] wrapped = new byte[unsignedCertificate.Length + signature.Length];
            Buffer.BlockCopy(unsignedCertificate, 0, wrapped, 0, unsignedCertificate.Length);
            wrapped[unsignedCertificate.Length - 1] = 1;
            Buffer.BlockCopy(signature, 0, wrapped, unsignedCertificate.Length, signature.Length);
            return wrapped;
        }

        static byte[] SignatureBytes(byte[] embeddedCertificate)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                BinaryWriter writer = new BinaryWriter(stream);
                writer.Write(Encoding.ASCII.GetBytes("SN"));
                writer.Write((byte)1);
                writer.Write((ushort)0);
                byte[] hashAlgorithm = Encoding.ASCII.GetBytes("SHA256");
                writer.Write((byte)hashAlgorithm.Length);
                writer.Write(hashAlgorithm);
                writer.Write((byte)AsymmetricEncryptionAlgorithm.RSA);

                if (embeddedCertificate == null)
                {
                    writer.Write((byte)0);
                }
                else
                {
                    writer.Write((byte)1);
                    writer.Write(embeddedCertificate);
                }

                writer.Flush();
                return stream.ToArray();
            }
        }

        static byte[] CertificateBytes(string serialNumber)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                CreateCertificate(CertificateType.User, serialNumber).WriteTo(stream);
                return stream.ToArray();
            }
        }

        static Certificate CreateCertificate(CertificateType type, string serialNumber)
        {
            return new Certificate(
                type,
                serialNumber,
                new CertificateProfile("Nesting Test"),
                CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>");
        }
    }
}
