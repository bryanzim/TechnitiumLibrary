using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TotpAtomicSeedTests
    {
        [Fact]
        public void SuccessfulValidationRejectsReplay()
        {
            AuthenticatorKeyUri uri = AuthenticatorKeyUri.Generate("Example", "user");
            using (Authenticator auth = new Authenticator(uri))
            {
                string code = auth.GetTOTP();
                Assert.True(auth.TryValidateTOTP(code, out long matched));
                Assert.Equal(matched, auth.LastAcceptedStep);
                Assert.False(auth.TryValidateTOTP(code, out _));
            }
        }

        [Fact]
        public void SeedLastAcceptedStepBlocksCurrentStep()
        {
            AuthenticatorKeyUri uri = AuthenticatorKeyUri.Generate("Example", "user");
            using (Authenticator auth = new Authenticator(uri))
            {
                string code = auth.GetTOTP();
                Assert.True(auth.TryValidateTOTP(code, out long matched));
                auth.SeedLastAcceptedStep(matched);
                Assert.Equal(matched, auth.LastAcceptedStep);
                Assert.False(auth.TryValidateTOTP(code, out _));
            }
        }

        [Fact]
        public void ConstructorSeedBlocksOlderSteps()
        {
            AuthenticatorKeyUri uri = AuthenticatorKeyUri.Generate("Example", "user");
            using (Authenticator auth = new Authenticator(uri, lastAcceptedStep: long.MaxValue - 1))
            {
                Assert.Equal(long.MaxValue - 1, auth.LastAcceptedStep);
                Assert.False(auth.TryValidateTOTP(auth.GetTOTP(), out _));
            }
        }
    }
}
