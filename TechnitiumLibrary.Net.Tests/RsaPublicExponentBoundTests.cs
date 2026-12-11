using System;
using System.Security.Cryptography;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RsaPublicExponentBoundTests
    {
        static string KeyXml(byte[] modulus, byte[] exponent)
        {
            return "<RSAKeyValue><Modulus>" + Convert.ToBase64String(modulus) + "</Modulus><Exponent>" + Convert.ToBase64String(exponent) + "</Exponent></RSAKeyValue>";
        }

        static byte[] Modulus2048()
        {
            byte[] modulus = new byte[256];
            Array.Fill(modulus, (byte)0xFF);
            modulus[0] = 0x80;
            return modulus;
        }

        [Fact]
        public void ImportRsaXmlAccepts65537()
        {
            using RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
            rsa.PersistKeyInCsp = false;
            AsymmetricCryptoKey.ImportRsaXml(rsa, KeyXml(Modulus2048(), [0x01, 0x00, 0x01]));
            Assert.Equal(2048, rsa.KeySize);
        }

        [Fact]
        public void EnsureRsaPublicExponentBoundAcceptsEightBytes()
        {
            AsymmetricCryptoKey.EnsureRsaPublicExponentBound([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09]);
        }

        [Theory]
        [InlineData(new byte[] { 0x01 })]
        [InlineData(new byte[] { 0x02 })]
        [InlineData(new byte[] { 0x00 })]
        [InlineData(new byte[] { 0x00, 0x01 })]
        [InlineData(new byte[] { 0x04 })]
        public void EnsureRsaPublicExponentBoundRejectsWeakOrEvenExponents(byte[] exponent)
        {
            Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.EnsureRsaPublicExponentBound(exponent));
        }

        [Fact]
        public void EnsureRsaPublicExponentBoundAcceptsThree()
        {
            AsymmetricCryptoKey.EnsureRsaPublicExponentBound([0x03]);
        }

        [Fact]
        public void ImportRsaXmlRejectsNineByteExponentBeforeProviderImport()
        {
            using RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
            rsa.PersistKeyInCsp = false;
            CryptoException ex = Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.ImportRsaXml(rsa, KeyXml(Modulus2048(), new byte[9] { 1, 2, 3, 4, 5, 6, 7, 8, 9 })));
            Assert.Contains("exponent", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void CreateUsingRejectsOversizedExponent()
        {
            byte[] exponent = new byte[AsymmetricCryptoKey.MaxRsaPublicExponentBytes + 1];
            for (int i = 0; i < exponent.Length; i++)
                exponent[i] = 0x01;

            RSAParameters parameters = new RSAParameters
            {
                Modulus = Modulus2048(),
                Exponent = exponent
            };

            CryptoException ex = Assert.Throws<CryptoException>(() => AsymmetricCryptoKey.CreateUsing(parameters));
            Assert.Contains("exponent", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void CreateUsingAccepts65537()
        {
            using RSACryptoServiceProvider source = new RSACryptoServiceProvider(2048);
            source.PersistKeyInCsp = false;
            RSAParameters parameters = source.ExportParameters(true);

            using AsymmetricCryptoKey key = AsymmetricCryptoKey.CreateUsing(parameters);
            Assert.NotNull(key);
        }
    }
}
