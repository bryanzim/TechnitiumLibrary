using System;

namespace TechnitiumLibrary.Net.Firewall
{
    static class FirewallRuleSelection
    {
        // NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC
        internal const int Policy2AllProfiles = 1 | 2 | 4;

        // Kept for callers that still walk the XP-era profile table.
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
