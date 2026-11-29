using System;
using System.IO;
using System.Numerics;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DiffieHellmanEmptyIntegerTests
    {
        [Fact]
        public void AnEmptyIntegerIsInvalidData()
        {
            Assert.Throws<InvalidDataException>(() => DiffieHellmanPublicKey.ReadPositiveNumber(Array.Empty<byte>()));
            Assert.Throws<InvalidDataException>(() => DiffieHellmanPublicKey.ReadPositiveNumber(null));
        }

        [Fact]
        public void APositiveIntegerStillParses()
        {
            Assert.Equal(new BigInteger(1), DiffieHellmanPublicKey.ReadPositiveNumber(new byte[] { 1 }));
        }
    }
}
