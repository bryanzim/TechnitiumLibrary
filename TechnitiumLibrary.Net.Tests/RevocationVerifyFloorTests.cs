using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RevocationVerifyFloorTests
    {
        [Fact]
        public void WeakHashAlgorithmsAreRejectedForVerification()
        {
            Assert.Throws<CryptoException>(() => HashAlgorithms.EnsureAllowedForVerification("MD5"));
            Assert.Throws<CryptoException>(() => HashAlgorithms.EnsureAllowedForVerification("SHA1"));
            HashAlgorithms.EnsureAllowedForVerification("SHA256");
        }
    }
}
