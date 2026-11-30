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

        const int Tcp = 6;
        const int Udp = 17;
        const int Any = 256;
        const int Unknown = -1;

        [Theory]
        [InlineData("C:\\app.exe", Any, null, null)]
        [InlineData("C:\\app.exe", Tcp, "443", null)]
        [InlineData(null, Tcp, "53", null)]
        [InlineData(null, Udp, "53,67-68", null)]
        [InlineData(null, Tcp, null, "1-65535")]
        [InlineData("C:\\app.exe", Tcp, "*", null)]
        public void ValidNewAllowRulesAreAccepted(string applicationPath, int protocol, string localPorts, string remotePorts)
        {
            FirewallRuleSelection.ValidateNewRule("rule", true, applicationPath, protocol, localPorts, remotePorts);
        }

        [Theory]
        [InlineData(null, Any, null, null)]
        [InlineData("", Any, null, null)]
        [InlineData("   ", Tcp, null, null)]
        [InlineData(null, Tcp, "*", null)]
        [InlineData(null, Tcp, "0", null)]
        [InlineData(null, Tcp, "65536", null)]
        [InlineData(null, Tcp, "-1", null)]
        [InlineData(null, Tcp, "80-70", null)]
        [InlineData(null, Tcp, "80-", null)]
        [InlineData(null, Tcp, "abc", null)]
        [InlineData(null, Tcp, "80,", null)]
        [InlineData(null, Tcp, "", null)]
        [InlineData(null, Tcp, null, "70000")]
        [InlineData(null, Any, "80", null)]
        [InlineData("C:\\app.exe", Any, "80", null)]
        [InlineData("C:\\app.exe", Unknown, null, null)]
        [InlineData("C:\\app.exe", Unknown, "80", null)]
        [InlineData("C:\\app.exe", 1, "80", null)]
        public void InvalidNewAllowRulesAreRejected(string applicationPath, int protocol, string localPorts, string remotePorts)
        {
            Assert.ThrowsAny<ArgumentException>(() => FirewallRuleSelection.ValidateNewRule("rule", true, applicationPath, protocol, localPorts, remotePorts));
        }

        [Fact]
        public void BlockRulesDoNotNeedAnApplicationOrPort()
        {
            FirewallRuleSelection.ValidateNewRule("rule", false, null, Any, null, null);
            Assert.ThrowsAny<ArgumentException>(() => FirewallRuleSelection.ValidateNewRule("rule", false, null, Any, "80", null));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("  ")]
        public void NewRulesRequireAName(string name)
        {
            Assert.Throws<ArgumentException>(() => FirewallRuleSelection.ValidateNewRule(name, true, "C:\\app.exe", Any, null, null));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData(65536)]
        public void PortsOutsideTheValidRangeAreRejected(int port)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => FirewallRuleSelection.ValidatePort(port, "port"));
        }

        [Theory]
        [InlineData(1)]
        [InlineData(65535)]
        public void PortsInsideTheValidRangeAreAccepted(int port)
        {
            FirewallRuleSelection.ValidatePort(port, "port");
        }

        [Fact]
        public void SinglePortRulesRequireTcpOrUdp()
        {
            FirewallRuleSelection.ValidateTransportProtocol(Tcp, "protocol");
            FirewallRuleSelection.ValidateTransportProtocol(Udp, "protocol");
            Assert.Throws<ArgumentException>(() => FirewallRuleSelection.ValidateTransportProtocol(Any, "protocol"));
            Assert.Throws<ArgumentException>(() => FirewallRuleSelection.ValidateTransportProtocol(Unknown, "protocol"));
        }

        [Fact]
        public void FailedNameVerificationAfterRenameRestoresTheOriginalName()
        {
            string current = "Technitium DNS";
            bool removeCalled = false;

            bool removed = FirewallRuleSelection.TryRemoveAfterRename(
                name => current = name,
                () => throw new InvalidOperationException("COM read failed"),
                "Technitium DNS",
                "Technitium DNS#deadbeef",
                () => removeCalled = true);

            Assert.False(removed);
            Assert.False(removeCalled);
            Assert.Equal("Technitium DNS", current);
        }

        [Fact]
        public void UnexpectedNameAfterRenameRestoresTheOriginalNameWithoutRemoving()
        {
            string current = "Technitium DNS";
            bool removeCalled = false;

            bool removed = FirewallRuleSelection.TryRemoveAfterRename(
                name => current = name,
                () => "some other name",
                "Technitium DNS",
                "Technitium DNS#deadbeef",
                () => removeCalled = true);

            Assert.False(removed);
            Assert.False(removeCalled);
            Assert.Equal("Technitium DNS", current);
        }

        [Fact]
        public void FailedRenameLeavesTheRuleAloneAndSkipsRemove()
        {
            int setCalls = 0;
            bool removeCalled = false;

            bool removed = FirewallRuleSelection.TryRemoveAfterRename(
                name => { setCalls++; throw new InvalidOperationException("COM set failed"); },
                () => "Technitium DNS",
                "Technitium DNS",
                "Technitium DNS#deadbeef",
                () => removeCalled = true);

            Assert.False(removed);
            Assert.False(removeCalled);
            Assert.Equal(1, setCalls);
        }

        [Fact]
        public void SuccessfulRenameAndRemoveReturnsTrue()
        {
            string current = "Technitium DNS";
            bool removeCalled = false;

            bool removed = FirewallRuleSelection.TryRemoveAfterRename(
                name => current = name,
                () => current,
                "Technitium DNS",
                "Technitium DNS#deadbeef",
                () => removeCalled = true);

            Assert.True(removed);
            Assert.True(removeCalled);
            Assert.Equal("Technitium DNS#deadbeef", current);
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
