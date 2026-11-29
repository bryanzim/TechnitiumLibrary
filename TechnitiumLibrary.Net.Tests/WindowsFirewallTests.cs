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
        public void LegacyPortRulesCoverEveryProfile()
        {
            int[] profiles = FirewallRuleSelection.LegacyProfiles;

            Assert.Equal(new int[] { 0, 1, 2 }, profiles);
            Assert.Equal(3, profiles.Distinct().Count());
        }
    }
}
