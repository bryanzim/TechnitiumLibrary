using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TotpMonotonicSeedTests
    {
        [Fact]
        public void SeedCannotLowerTheReplayFloor()
        {
            AuthenticatorKeyUri uri = AuthenticatorKeyUri.Generate("Example", "user");
            using (Authenticator auth = new Authenticator(uri, lastAcceptedStep: 100))
            {
                auth.SeedLastAcceptedStep(50);
                Assert.Equal(100, auth.LastAcceptedStep);
                auth.SeedLastAcceptedStep(150);
                Assert.Equal(150, auth.LastAcceptedStep);
            }
        }
    }
}
