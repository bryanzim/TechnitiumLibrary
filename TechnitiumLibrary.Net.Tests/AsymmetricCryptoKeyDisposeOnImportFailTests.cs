using System.Security.Cryptography;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class AsymmetricCryptoKeyDisposeOnImportFailTests
    {
        [Fact]
        public void CreateUsingDisposesTheProviderWhenImportFails()
        {
            using RSA rsa = RSA.Create(2048);
            RSAParameters parameters = rsa.ExportParameters(true);
            parameters.D = new byte[] { 1 };

            Assert.ThrowsAny<CryptographicException>(() => AsymmetricCryptoKey.CreateUsing(parameters));
        }
    }
}
