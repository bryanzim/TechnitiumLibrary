using TechnitiumLibrary.Net.Firewall;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class FirewallApplicationRemovalScopeTests
    {
        static bool Matches(string localPorts = "*", string remotePorts = "*", string localAddresses = "*", string remoteAddresses = "*", bool enabled = true, bool isAllow = true, bool isInbound = true, bool matched = true)
        {
            return FirewallRuleSelection.MatchesManagedApplicationRule(matched, enabled, isAllow, isInbound, localPorts, remotePorts, localAddresses, remoteAddresses);
        }

        [Fact]
        public void AnUnscopedRuleCreatedByAddApplicationIsRemovable()
        {
            Assert.True(Matches());
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData(" ")]
        [InlineData("*")]
        [InlineData(" * ")]
        public void UnsetOrWildcardScopeFieldsCountAsUnrestricted(string value)
        {
            Assert.True(Matches(localPorts: value, remotePorts: value, localAddresses: value, remoteAddresses: value));
        }

        [Theory]
        [InlineData("443")]
        [InlineData("1000-2000")]
        [InlineData("80,443")]
        public void APortRestrictedRuleForTheSameProgramIsNotRemoved(string ports)
        {
            Assert.False(Matches(remotePorts: ports));
            Assert.False(Matches(localPorts: ports));
        }

        [Theory]
        [InlineData("10.0.0.0/8")]
        [InlineData("192.168.1.5")]
        [InlineData("LocalSubnet")]
        [InlineData("Internet")]
        public void AnAddressScopedRuleForTheSameProgramIsNotRemoved(string addresses)
        {
            Assert.False(Matches(remoteAddresses: addresses));
            Assert.False(Matches(localAddresses: addresses));
        }

        [Fact]
        public void TheEnabledInboundAllowRequirementStillApplies()
        {
            Assert.False(Matches(enabled: false));
            Assert.False(Matches(isAllow: false));
            Assert.False(Matches(isInbound: false));
            Assert.False(Matches(matched: false));
        }
    }
}
