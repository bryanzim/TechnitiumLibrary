using System;
using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CertificateParseFailureAndRsaBoundTests
    {
        static string KeyXml(byte[] modulus)
        {
            return "<RSAKeyValue><Modulus>" + Convert.ToBase64String(modulus) + "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
        }

        static byte[] Modulus(int bits)
        {
            byte[] modulus = new byte[(bits + 7) / 8];
            Array.Fill(modulus, (byte)0xFF);

            int extra = (modulus.Length * 8) - bits;
            modulus[0] = (byte)(0xFF >> extra);

            return modulus;
        }

        static byte[] CertificateWithRevocationUri(string revocationUri)
        {
            Certificate certificate = new Certificate(CertificateType.User, "serial", new CertificateProfile("Test"), CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA, "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>");

            byte[] unsigned;
            using (MemoryStream ms = new MemoryStream())
            {
                certificate.WriteTo(ms);
                unsigned = ms.ToArray();
            }

            //an unsigned version 1 certificate ends with: revocation uri length (0), signature flag (0)
            Assert.Equal(0, unsigned[^1]);
            Assert.Equal(0, unsigned[^2]);

            byte[] uri = Encoding.UTF8.GetBytes(revocationUri);

            using (MemoryStream ms = new MemoryStream())
            {
                ms.Write(unsigned, 0, unsigned.Length - 2);
                ms.WriteByte((byte)uri.Length);
                ms.Write(uri, 0, uri.Length);
                ms.WriteByte(0);
                return ms.ToArray();
            }
        }

        static byte[] Profile(CertificateProfileFlags flags, string field)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(ms);
                bW.Write(Encoding.ASCII.GetBytes("CP"));
                bW.Write((byte)1);
                bW.Write((uint)flags);
                bW.Write((uint)0);

                byte[] buffer = Encoding.UTF8.GetBytes(field);
                bW.Write((byte)buffer.Length);
                bW.Write(buffer);

                return ms.ToArray();
            }
        }

        static byte[] PrivateKeyFile(string xml)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(ms);
                bW.Write(Encoding.ASCII.GetBytes("AK"));
                bW.Write((byte)1);
                bW.Write((byte)AsymmetricEncryptionAlgorithm.RSA);
                byte[] buffer = Encoding.ASCII.GetBytes(xml);
                bW.Write((ushort)buffer.Length);
                bW.Write(buffer);

                return ms.ToArray();
            }
        }

        [Fact]
        public void ValidRevocationUriParses()
        {
            Certificate certificate = new Certificate(new MemoryStream(CertificateWithRevocationUri("https://example.com/revoked")));

            Assert.Equal("https://example.com/revoked", certificate.RevocationURL.AbsoluteUri);
        }

        [Theory]
        [InlineData("not a uri")]
        [InlineData("/relative/path")]
        [InlineData("http://")]
        [InlineData("://broken")]
        public void MalformedRevocationUriIsReportedAsAnInvalidCertificate(string uri)
        {
            InvalidCertificateException ex = Assert.Throws<InvalidCertificateException>(() => new Certificate(new MemoryStream(CertificateWithRevocationUri(uri))));

            Assert.IsType<UriFormatException>(ex.InnerException);
        }

        [Theory]
        [InlineData("not an email")]
        [InlineData("")]
        [InlineData("@example.com")]
        [InlineData("a@")]
        public void MalformedProfileEmailAddressIsReportedAsAnInvalidCertificate(string email)
        {
            Assert.Throws<InvalidCertificateException>(() => new CertificateProfile(new MemoryStream(Profile(CertificateProfileFlags.EmailAddress, email))));
        }

        [Fact]
        public void ValidProfileEmailAddressStillParses()
        {
            CertificateProfile profile = new CertificateProfile(new MemoryStream(Profile(CertificateProfileFlags.EmailAddress, "alice@example.com")));

            Assert.Equal("alice@example.com", profile.EmailAddress.Address);
        }

        [Theory]
        [InlineData("not a url")]
        [InlineData("javascript:alert(1)")]
        [InlineData("")]
        public void MalformedProfileWebsiteIsRejectedAsACryptoFormatError(string website)
        {
            Assert.ThrowsAny<CryptoException>(() => new CertificateProfile(new MemoryStream(Profile(CertificateProfileFlags.Website, website))));
        }

        [Theory]
        [InlineData(1)]
        [InlineData(2048)]
        [InlineData(2049)]
        [InlineData(4096)]
        [InlineData(16384)]
        [InlineData(16385)]
        public void ModulusBitLengthIsMeasuredFromTheXml(int bits)
        {
            //the helper reports the bit length of the modulus value, ignoring leading zero bytes
            byte[] padded = new byte[(bits + 7) / 8 + 3];
            Buffer.BlockCopy(Modulus(bits), 0, padded, 3, padded.Length - 3);

            Assert.Equal(bits, AsymmetricCryptoKey.GetRsaXmlModulusBits(KeyXml(padded)));
        }

        [Fact]
        public void RsaPublicKeyAtTheLimitIsNotRejectedForSize()
        {
            //a 16384 bit modulus passes the size bound; whether the provider then accepts the bytes as a key is not this check's concern
            string xml = KeyXml(Modulus(AsymmetricCryptoKey.MaxRsaKeySizeBits));

            CryptoException ex = Record.Exception(() => AsymmetricCryptoKey.EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm.RSA, xml)) as CryptoException;

            Assert.True(ex is null || !ex.Message.Contains("at most"), ex?.Message);
        }

        [Theory]
        [InlineData(16385)]
        [InlineData(32768)]
        [InlineData(400000)]
        public void OversizedRsaPublicKeyIsRejected(int bits)
        {
            CryptoException ex = Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm.RSA, KeyXml(Modulus(bits))));

            Assert.Contains("at most", ex.Message);
        }

        [Fact]
        public void OversizedRsaKeyIsRejectedWhenReadingAKeyFile()
        {
            //an 8191 byte modulus keeps the XML under the 64 KiB key field limit
            string xml = KeyXml(Modulus(65536 - 8));

            Assert.Throws<CryptoException>(() => new AsymmetricCryptoKey(new MemoryStream(PrivateKeyFile(xml))));
        }

        [Fact]
        public void OversizedRsaKeyIsRejectedForStaticVerifyAndEncrypt()
        {
            string xml = KeyXml(Modulus(32768));

            Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.Encrypt(new byte[] { 1 }, AsymmetricEncryptionAlgorithm.RSA, xml));
            Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.Verify(new byte[32], new byte[4096], "SHA256", AsymmetricEncryptionAlgorithm.RSA, xml));
        }

        [Fact]
        public void OversizedRsaKeyGenerationIsRejected()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, AsymmetricCryptoKey.MaxRsaKeySizeBits + 1));
        }

        [Fact]
        public void NormalRsaKeysStillPass()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                AsymmetricCryptoKey.EnsurePublicKeyStrength(AsymmetricEncryptionAlgorithm.RSA, key.GetPublicKey());

                using (MemoryStream ms = new MemoryStream())
                {
                    key.WriteTo(ms);
                    ms.Position = 0;

                    using (AsymmetricCryptoKey copy = new AsymmetricCryptoKey(ms))
                        Assert.Equal(key.GetPublicKey(), copy.GetPublicKey());
                }
            }
        }
    }
}
