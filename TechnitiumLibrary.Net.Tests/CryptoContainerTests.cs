using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CryptoContainerTests
    {
        [Fact]
        public void PlaintextContainerRoundTripsAsVersion0()
        {
            using (CertificateStore store = CreateStore(null))
            using (MemoryStream stream = new MemoryStream())
            {
                store.WriteTo(stream);
                byte[] raw = stream.ToArray();

                Assert.Equal(new byte[] { (byte)'C', (byte)'C', 0 }, new byte[] { raw[0], raw[1], raw[2] });

                stream.Position = 0;
                using (CertificateStore loaded = new CertificateStore(stream))
                {
                    Assert.Equal("container-1", loaded.Certificate.SerialNumber);
                    Assert.NotNull(loaded.PrivateKey);
                }
            }
        }

        [Fact]
        public void PasswordContainerRoundTripsAsVersion3()
        {
            using (CertificateStore store = CreateStore("correct horse"))
            using (MemoryStream stream = new MemoryStream())
            {
                store.WriteTo(stream);
                byte[] raw = stream.ToArray();

                Assert.Equal(new byte[] { (byte)'C', (byte)'C', 3 }, new byte[] { raw[0], raw[1], raw[2] });

                stream.Position = 0;
                using (CertificateStore loaded = new CertificateStore(stream, "correct horse"))
                    Assert.Equal("container-1", loaded.Certificate.SerialNumber);
            }
        }

        [Fact]
        public void PasswordContainerRejectsATamperedCiphertext()
        {
            using (CertificateStore store = CreateStore("correct horse"))
            using (MemoryStream stream = new MemoryStream())
            {
                store.WriteTo(stream);
                byte[] raw = stream.ToArray();
                raw[raw.Length - 1] ^= 0x01;

                using (MemoryStream tampered = new MemoryStream(raw, false))
                {
                    CryptoException error = Assert.Throws<CryptoException>(() => new CertificateStore(tampered, "correct horse"));
                    Assert.Contains("tampered", error.Message);
                }
            }
        }

        [Fact]
        public void APasswordRejectsVersion0Plaintext()
        {
            byte[] plaintext;
            using (CertificateStore encrypted = CreateStore("correct horse"))
            using (CertificateStore plain = CreateStore(null))
            using (MemoryStream stream = new MemoryStream())
            {
                encrypted.WriteTo(stream);

                stream.SetLength(0);
                stream.Position = 0;
                plain.WriteTo(stream);
                plaintext = stream.ToArray();
            }

            Assert.Equal(0, plaintext[2]);

            using (MemoryStream stream = new MemoryStream(plaintext, false))
                Assert.Throws<InvalidCryptoContainerException>(() => new CertificateStore(stream, "correct horse"));

            using (MemoryStream stream = new MemoryStream(plaintext, false))
            using (CertificateStore loaded = new CertificateStore(stream))
                Assert.Equal("container-1", loaded.Certificate.SerialNumber);
        }

        [Fact]
        public void WriteToTruncatesAStaleTail()
        {
            using (CertificateStore store = CreateStore("correct horse"))
            {
                byte[] buffer = new byte[10000];
                using (MemoryStream stream = new MemoryStream(buffer, 0, buffer.Length, true, true))
                {
                    store.WriteTo(stream);
                    long endPosition = stream.Position;
                    Assert.Equal(endPosition, stream.Length);
                    Assert.True(endPosition < 10000);

                    stream.Position = 0;
                    using (CertificateStore loaded = new CertificateStore(stream, "correct horse"))
                        Assert.Equal("container-1", loaded.Certificate.SerialNumber);
                }
            }
        }

        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        public void LegacyEncryptedVersionsAreRejected(byte version)
        {
            byte[] raw = Encoding.ASCII.GetBytes("CC");
            byte[] container = new byte[] { raw[0], raw[1], version };

            using (MemoryStream stream = new MemoryStream(container, false))
            {
                CryptoException error = Assert.Throws<CryptoException>(() => new CertificateStore(stream, "correct horse"));

                Assert.Equal(typeof(CryptoException), error.GetType());
                Assert.Contains("do not authenticate the IV", error.Message);
            }
        }

        static CertificateStore CreateStore(string password)
        {
            AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            Certificate certificate = new Certificate(
                CertificateType.User,
                "container-1",
                new CertificateProfile("Container Test"),
                CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                key.GetPublicKey());

            if (password == null)
                return new CertificateStore(certificate, key);

            return new CertificateStore(certificate, key, password);
        }
    }
}
