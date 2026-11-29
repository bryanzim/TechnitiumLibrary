using System;

namespace TechnitiumLibrary.Net.Firewall
{
    static class FirewallRuleSelection
    {
        // NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC
        internal const int Policy2AllProfiles = 1 | 2 | 4;

        // Kept for callers that still walk the XP-era profile table.
        internal static readonly int[] LegacyProfiles = new int[] { 0, 1, 2 };

        internal static bool LocalPortsInclude(string localPorts, int port)
        {
            if (string.IsNullOrEmpty(localPorts) || (port < 0) || (port > 65535))
                return false;

            foreach (string part in localPorts.Split(','))
            {
                string token = part.Trim();
                if (token.Length == 0)
                    continue;

                if (token == "*")
                    return true;

                int dash = token.IndexOf('-');
                if (dash >= 0)
                {
                    if (int.TryParse(token.Substring(0, dash), out int low) && int.TryParse(token.Substring(dash + 1), out int high) && (port >= low) && (port <= high))
                        return true;

                    continue;
                }

                if (int.TryParse(token, out int exact) && (exact == port))
                    return true;
            }

            return false;
        }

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
