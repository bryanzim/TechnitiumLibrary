using System;
using System.Linq;
using TechnitiumLibrary.Net.Firewall;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class WindowsFirewallTests
    {
        [Fact]
        public void RemovingARuleUsesAUniqueName()
        {
            string first = FirewallRuleSelection.UniqueRuleName("Technitium DNS");
            string second = FirewallRuleSelection.UniqueRuleName("Technitium DNS");

            Assert.NotEqual(first, second);
            Assert.StartsWith("Technitium DNS#", first);
            Assert.StartsWith("rule#", FirewallRuleSelection.UniqueRuleName(null));

            string trimmed = FirewallRuleSelection.UniqueRuleName(new string('a', 250));
            Assert.True(trimmed.Length <= 200);
            Assert.Contains("#", trimmed);
        }

        [Fact]
        public void FailedRemoveAfterRenameRestoresTheOriginalName()
        {
            string current = "Technitium DNS";
            bool removed = FirewallRuleSelection.TryRemoveAfterRename(
                name => current = name,
                () => current,
                "Technitium DNS",
                "Technitium DNS#deadbeef",
                () => throw new InvalidOperationException("COM remove failed"));

            Assert.False(removed);
            Assert.Equal("Technitium DNS", current);
        }

        [Fact]
        public void LegacyPortRulesCoverEveryProfile()
        {
            int[] profiles = FirewallRuleSelection.LegacyProfiles;

            Assert.Equal(new int[] { 0, 1, 2 }, profiles);
            Assert.Equal(3, profiles.Distinct().Count());
        }

        [Fact]
        public void Policy2RulesCoverDomainPrivateAndPublic()
        {
            const int domain = 1;
            const int privateProfile = 2;
            const int publicProfile = 4;

            Assert.Equal(domain | privateProfile | publicProfile, FirewallRuleSelection.Policy2AllProfiles);
            Assert.Equal(domain, FirewallRuleSelection.Policy2AllProfiles & domain);
            Assert.Equal(privateProfile, FirewallRuleSelection.Policy2AllProfiles & privateProfile);
            Assert.Equal(publicProfile, FirewallRuleSelection.Policy2AllProfiles & publicProfile);
        }

        [Fact]
        public void LocalPortsIncludeRangesAndWildcard()
        {
            Assert.True(FirewallRuleSelection.LocalPortsInclude("80-90", 80));
            Assert.True(FirewallRuleSelection.LocalPortsInclude("80-90", 90));
            Assert.False(FirewallRuleSelection.LocalPortsInclude("80-90", 79));
            Assert.True(FirewallRuleSelection.LocalPortsInclude("*", 80));
            Assert.True(FirewallRuleSelection.LocalPortsInclude("443", 443));
            Assert.False(FirewallRuleSelection.LocalPortsInclude("443", 80));
            Assert.True(FirewallRuleSelection.LocalPortsInclude("80, 443, 8080-8081", 8081));
        }

        [Fact]
        public void PortRemovalDoesNotMatchWildcardLocalPorts()
        {
            Assert.False(FirewallRuleSelection.LocalPortsTargetPort("*", 53));
            Assert.False(FirewallRuleSelection.LocalPortsTargetPort("*", 80));
            Assert.True(FirewallRuleSelection.LocalPortsTargetPort("53", 53));
            Assert.True(FirewallRuleSelection.LocalPortsTargetPort("50-60", 53));
            Assert.False(FirewallRuleSelection.LocalPortsTargetPort("80, 443", 53));
        }

        [Fact]
        public void PortRemovalOnlyMatchesEnabledInboundAllowRules()
        {
            Assert.True(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: false, isAllow: true, isInbound: true));
            Assert.True(FirewallRuleSelection.MatchesRemovablePortRule("53", 53, enabled: false, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesRemovablePortRule("53", 53, enabled: false, isAllow: false, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: false, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: true, isInbound: false));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("*", 53, enabled: true, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("80,443", 80, enabled: true, isAllow: true, isInbound: true));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("1000-2000", 1500, enabled: true, isAllow: true, isInbound: true));
            Assert.True(FirewallRuleSelection.LocalPortsExactPort("80", 80));
            Assert.False(FirewallRuleSelection.LocalPortsExactPort("80,443", 80));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: true, isInbound: true, applicationName: "C:\\app.exe", remoteAddresses: null));
            Assert.False(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: true, isInbound: true, applicationName: null, remoteAddresses: "10.0.0.0/8"));
            Assert.True(FirewallRuleSelection.MatchesManagedPortRule("53", 53, enabled: true, isAllow: true, isInbound: true, applicationName: null, remoteAddresses: "*"));
        }
    }
}
