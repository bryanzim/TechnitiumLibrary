using System.IO;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SymmetricCryptoKeyAuthTests
    {
        [Fact]
        public void EncryptUsesAFreshIvAndRoundTripsWithMac()
        {
            using SymmetricCryptoKey key = new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.Rijndael, 256);
            byte[] pinnedIv = new byte[key.IV.Length];
            pinnedIv[0] = 0xA5;
            key.IV = pinnedIv;

            byte[] plain = Encoding.UTF8.GetBytes("authenticated-cbc");

            using MemoryStream firstCipher = new MemoryStream();
            using MemoryStream secondCipher = new MemoryStream();
            key.Encrypt(new MemoryStream(plain), firstCipher);
            key.Encrypt(new MemoryStream(plain), secondCipher);

            byte[] a = firstCipher.ToArray();
            byte[] b = secondCipher.ToArray();
            byte[] ivA = a[..pinnedIv.Length];
            byte[] ivB = b[..pinnedIv.Length];
            Assert.NotEqual(pinnedIv, ivA);
            Assert.NotEqual(pinnedIv, ivB);
            Assert.NotEqual(ivA, ivB);
            Assert.True(a.Length > plain.Length + pinnedIv.Length + 32);

            using MemoryStream clear = new MemoryStream();
            key.Decrypt(new MemoryStream(a), clear);
            Assert.Equal(plain, clear.ToArray());
        }

        [Fact]
        public void DecryptRejectsATamperedCiphertext()
        {
            using SymmetricCryptoKey key = new SymmetricCryptoKey(SymmetricEncryptionAlgorithm.Rijndael, 256);
            byte[] plain = Encoding.UTF8.GetBytes("do-not-forge");

            using MemoryStream cipher = new MemoryStream();
            key.Encrypt(new MemoryStream(plain), cipher);
            byte[] bytes = cipher.ToArray();
            bytes[key.IV.Length] ^= 0x5A;

            using MemoryStream rejected = new MemoryStream();
            CryptoException ex = Assert.Throws<CryptoException>(() => key.Decrypt(new MemoryStream(bytes), rejected));
            Assert.Equal("SymmetricCryptoKey authentication failed.", ex.Message);
            Assert.Equal(0, rejected.Length);
        }
    }
}
