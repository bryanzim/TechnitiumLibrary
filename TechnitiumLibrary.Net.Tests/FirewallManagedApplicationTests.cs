using TechnitiumLibrary.Net.Firewall;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class FirewallManagedApplicationTests
    {
        [Fact]
        public void ManagedApplicationRulesRequireEnabledInboundAllow()
        {
            Assert.True(FirewallRuleSelection.MatchesManagedApplicationRule(true, enabled: true, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedApplicationRule(true, enabled: false, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedApplicationRule(true, enabled: true, isAllow: false, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedApplicationRule(true, enabled: true, isAllow: true, isInbound: false));
            Assert.False(FirewallRuleSelection.MatchesManagedApplicationRule(false, enabled: true, isAllow: true, isInbound: true));
        }
    }
}
