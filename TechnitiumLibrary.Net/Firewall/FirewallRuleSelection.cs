using System;

namespace TechnitiumLibrary.Net.Firewall
{
    static class FirewallRuleSelection
    {
        // NET_FW_PROFILE_DOMAIN, NET_FW_PROFILE_STANDARD, and NET_FW_PROFILE_CURRENT.
        internal static readonly int[] LegacyProfiles = new int[] { 0, 1, 2 };

        internal static string UniqueRuleName(string name)
        {
            string suffix = "#" + Guid.NewGuid().ToString("N");
            const int limit = 200;

            if (string.IsNullOrEmpty(name))
                return "rule" + suffix;

            if (name.Length + suffix.Length <= limit)
                return name + suffix;

            return name.Substring(0, limit - suffix.Length) + suffix;
        }
    }
}
