using System;
using System.Security.Cryptography;
using System.Text;
using TechnitiumLibrary.Net.Tor;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TorHashPasswordTests
    {
        [Fact]
        public void HashControlPasswordIsDeterministicForFixedSalt()
        {
            byte[] salt = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
            string first = TorController.HashControlPassword("secret", salt, 96);
            string second = TorController.HashControlPassword("secret", salt, 96);

            Assert.Equal(first, second);
            Assert.StartsWith("16:", first);
            Assert.Equal(3 + (8 + 1 + 20) * 2, first.Length); // "16:" + hex(salt+indicator+sha1)
        }

        [Fact]
        public void HashControlPasswordRejectsBadSaltLength()
        {
            Assert.Throws<ArgumentException>(() => TorController.HashControlPassword("secret", new byte[4]));
        }
    }
}
