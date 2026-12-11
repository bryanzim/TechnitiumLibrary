using System;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pbkdf2Tests
    {
        [Fact]
        public void GetBytesContinuesWhereThePreviousCallStopped()
        {
            byte[] password = Encoding.UTF8.GetBytes("password");
            byte[] salt = Encoding.UTF8.GetBytes("salt");
            const int iterations = 2;

            byte[] first;
            byte[] second;

            using (PBKDF2 sequential = PBKDF2.CreateHMACSHA1(password, salt, iterations))
            {
                first = sequential.GetBytes(10);
                second = sequential.GetBytes(10);

                sequential.Reset();
                Assert.Equal(first, sequential.GetBytes(10));
            }

            using (PBKDF2 once = PBKDF2.CreateHMACSHA1(password, salt, iterations))
            {
                byte[] all = once.GetBytes(20);
                byte[] joined = new byte[20];
                Buffer.BlockCopy(first, 0, joined, 0, 10);
                Buffer.BlockCopy(second, 0, joined, 10, 10);
                Assert.Equal(all, joined);
            }

#pragma warning disable SYSLIB0060
            using (Rfc2898DeriveBytes rfc = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA1))
#pragma warning restore SYSLIB0060
            {
                Assert.Equal(rfc.GetBytes(10), first);
                Assert.Equal(rfc.GetBytes(10), second);
            }
        }

        [Fact]
        public void GetBytesContinuesAcrossABlockBoundary()
        {
            byte[] password = Encoding.UTF8.GetBytes("password");
            byte[] salt = Encoding.UTF8.GetBytes("salt");
            const int iterations = 1;

            byte[] first;
            byte[] second;

            using (PBKDF2 sequential = PBKDF2.CreateHMACSHA256(password, salt, iterations))
            {
                first = sequential.GetBytes(15);
                second = sequential.GetBytes(25);
            }

#pragma warning disable SYSLIB0060
            using (Rfc2898DeriveBytes rfc = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
#pragma warning restore SYSLIB0060
            {
                Assert.Equal(rfc.GetBytes(15), first);
                Assert.Equal(rfc.GetBytes(25), second);
            }

            using (PBKDF2 once = PBKDF2.CreateHMACSHA256(password, salt, iterations))
            {
                byte[] all = once.GetBytes(40);
                byte[] joined = new byte[40];
                Buffer.BlockCopy(first, 0, joined, 0, 15);
                Buffer.BlockCopy(second, 0, joined, 15, 25);
                Assert.Equal(all, joined);
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        public void IterationCountBelowOneIsRejected(int iterationCount)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => PBKDF2.CreateHMACSHA1("password", new byte[] { 1, 2, 3 }, iterationCount));
        }

        [Fact]
        public void SaltPropertyReturnsAnIndependentCopy()
        {
            byte[] salt = new byte[] { 9, 8, 7, 6 };
            using (PBKDF2 derived = PBKDF2.CreateHMACSHA256("password", salt, 2))
            {
                salt[0] = 0xFF;
                Assert.Equal(new byte[] { 9, 8, 7, 6 }, derived.Salt);

                byte[] exposed = derived.Salt;
                exposed[1] = 0xAA;
                Assert.Equal(new byte[] { 9, 8, 7, 6 }, derived.Salt);
            }
        }

        [Fact]
        public void DisposeWipesLeftoverDerivedKeyBytesInTheBlockBuffer()
        {
            // AES-192 CryptoContainer needs 48 bytes from SHA-256 PBKDF2 (hLen 32), leaving 16 DK bytes buffered.
            PBKDF2 derived = PBKDF2.CreateHMACSHA256("correct horse", new byte[] { 1, 2, 3, 4 }, 2);
            byte[] leftover;
            try
            {
                derived.GetBytes(48);
                leftover = (byte[])typeof(PBKDF2).GetField("_blockBuffer", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(derived);
                Assert.NotNull(leftover);
                Assert.Equal(32, leftover.Length);
                Assert.Contains(leftover, b => b != 0);
            }
            finally
            {
                derived.Dispose();
            }

            Assert.Null(typeof(PBKDF2).GetField("_blockBuffer", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(derived));
            Assert.All(leftover, b => Assert.Equal(0, b));
        }
    }
}
