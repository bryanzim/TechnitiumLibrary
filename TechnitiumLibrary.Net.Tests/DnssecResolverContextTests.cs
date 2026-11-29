using TechnitiumLibrary.Net.Dns;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnssecResolverContextTests
    {
        [Fact]
        public void ResolverContextStartsWithKeyTrapBudgets()
        {
            DnsClient.ResolverContext context = new DnsClient.ResolverContext();

            Assert.True(context.MaxCryptoValidations > 0);
            Assert.True(context.MaxCryptoSuspensions > 0);
            Assert.True(context.MaxCryptoFailures > 0);
            Assert.True(context.MaxOutboundRequests > 0);
        }
    }
}
