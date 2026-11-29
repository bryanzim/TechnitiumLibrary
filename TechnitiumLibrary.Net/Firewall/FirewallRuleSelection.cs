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
            return LocalPortsInclude(localPorts, port, true);
        }

        // RemovePort/PortExists must not treat LocalPorts="*" as a match for one specific port.
        // Those rules cover every port and deleting them removes unrelated allow/block policy.
        internal static bool LocalPortsTargetPort(string localPorts, int port)
        {
            return LocalPortsInclude(localPorts, port, false);
        }

        // AddPort creates inbound allow rules (sometimes disabled). PortExists requires enabled;
        // RemovePort also cleans disabled allow inbound rules it created with enable:false.
        internal static bool MatchesManagedPortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, null, null, requireEnabled: true);
        }

        internal static bool MatchesRemovablePortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, null, null, requireEnabled: false);
        }

        internal static bool MatchesManagedPortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound, string applicationName, string remoteAddresses)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, applicationName, remoteAddresses, requireEnabled: true);
        }

        internal static bool MatchesRemovablePortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound, string applicationName, string remoteAddresses)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, applicationName, remoteAddresses, requireEnabled: false);
        }

        static bool MatchesManagedPortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound, string applicationName, string remoteAddresses, bool requireEnabled)
        {
            if ((requireEnabled && !enabled) || !isAllow || !isInbound)
                return false;

            // AddPort creates port-only rules (no application, any remote). Ignore scoped rules from other tools.
            if (!string.IsNullOrEmpty(applicationName))
                return false;

            if (!string.IsNullOrEmpty(remoteAddresses) && (remoteAddresses.Trim() != "*"))
                return false;

            // Only exact single-port rules created by AddPort. Ranges and multi-port lists are unrelated policy.
            return LocalPortsExactPort(localPorts, port);
        }

        internal static bool LocalPortsExactPort(string localPorts, int port)
        {
            if (string.IsNullOrEmpty(localPorts) || (port < 0) || (port > 65535))
                return false;

            string token = localPorts.Trim();
            return int.TryParse(token, out int exact) && (exact == port);
        }

        // AddApplication/AddRuleVista defaults are enabled inbound allow. Removals and existence
        // checks must not delete or prefer unrelated block/outbound/disabled rules for the same app.
        internal static bool MatchesManagedApplicationRule(bool nameOrPathMatched, bool enabled, bool isAllow, bool isInbound)
        {
            return nameOrPathMatched && enabled && isAllow && isInbound;
        }

        static bool LocalPortsInclude(string localPorts, int port, bool includeWildcard)
        {
            if (string.IsNullOrEmpty(localPorts) || (port < 0) || (port > 65535))
                return false;

            foreach (string part in localPorts.Split(','))
            {
                string token = part.Trim();
                if (token.Length == 0)
                    continue;

                if (token == "*")
                    return includeWildcard;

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

        // Rename then remove. If remove fails, restore the original name so a live rule is not left mangled.
        internal static bool TryRemoveAfterRename(Action<string> setName, Func<string> getName, string originalName, string uniqueName, Action remove)
        {
            try
            {
                setName(uniqueName);
            }
            catch
            {
                return false;
            }

            if (!string.Equals(getName(), uniqueName, StringComparison.Ordinal))
                return false;

            try
            {
                remove();
                return true;
            }
            catch
            {
                try
                {
                    setName(originalName);
                }
                catch
                { }

                return false;
            }
        }
    }
}
