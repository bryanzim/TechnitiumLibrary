using System;
using System.Globalization;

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

        // AddPort creates rules with no remote ports and no local address scope; such rules count as unrestricted too.
        internal static bool MatchesManagedPortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound, string applicationName, string remotePorts, string localAddresses, string remoteAddresses)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, applicationName, remoteAddresses, requireEnabled: true)
                && IsUnrestricted(remotePorts)
                && IsUnrestricted(localAddresses);
        }

        internal static bool MatchesRemovablePortRule(string localPorts, int port, bool enabled, bool isAllow, bool isInbound, string applicationName, string remotePorts, string localAddresses, string remoteAddresses)
        {
            return MatchesManagedPortRule(localPorts, port, enabled, isAllow, isInbound, applicationName, remoteAddresses, requireEnabled: false)
                && IsUnrestricted(remotePorts)
                && IsUnrestricted(localAddresses);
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

        // AddApplication creates a rule with no port and no address scope. A rule for the same program that another tool or an administrator
        // restricted to particular ports or remote/local addresses is unrelated policy, so it must not be removed by path alone.
        internal static bool MatchesManagedApplicationRule(bool nameOrPathMatched, bool enabled, bool isAllow, bool isInbound, string localPorts, string remotePorts, string localAddresses, string remoteAddresses)
        {
            return MatchesManagedApplicationRule(nameOrPathMatched, enabled, isAllow, isInbound)
                && IsUnscopedRule(localPorts, remotePorts, localAddresses, remoteAddresses);
        }

        // True when no port or address field narrows the rule. RuleExistsVista uses this so a rule that an administrator or another tool
        // scoped to particular ports or addresses is not reported as the rule AddApplication created.
        internal static bool IsUnscopedRule(string localPorts, string remotePorts, string localAddresses, string remoteAddresses)
        {
            return IsUnrestricted(localPorts)
                && IsUnrestricted(remotePorts)
                && IsUnrestricted(localAddresses)
                && IsUnrestricted(remoteAddresses);
        }

        // Windows reports an unscoped port or address field as "*" (or empty when it was never set).
        static bool IsUnrestricted(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return true;

            return value.Trim() == "*";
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

        const int ProtocolTcp = 6;
        const int ProtocolUdp = 17;
        const int ProtocolAny = 256;

        // Validates the arguments of a new rule before any COM object is touched, so a bad call fails instead of
        // creating an allow-everything rule (an Allow rule with no application and no port constrains nothing).
        internal static void ValidateNewRule(string? name, bool isAllow, string? applicationPath, int protocol, string? localPorts, string? remotePorts)
        {
            if (string.IsNullOrWhiteSpace(name))
                throw new ArgumentException("A firewall rule name is required.", nameof(name));

            if ((protocol != ProtocolAny) && ((protocol < 0) || (protocol > 255)))
                throw new ArgumentOutOfRangeException(nameof(protocol), "The protocol is not valid for a firewall rule.");

            bool hasApplication = !string.IsNullOrWhiteSpace(applicationPath);
            bool hasLocalPorts = localPorts != null;
            bool hasRemotePorts = remotePorts != null;

            bool constrainsPorts = false;

            if (hasLocalPorts)
                constrainsPorts |= ValidatePortList(localPorts!, nameof(localPorts));

            if (hasRemotePorts)
                constrainsPorts |= ValidatePortList(remotePorts!, nameof(remotePorts));

            if (hasLocalPorts || hasRemotePorts)
            {
                // Windows only accepts ports for TCP and UDP rules.
                if ((protocol != ProtocolTcp) && (protocol != ProtocolUdp))
                    throw new ArgumentException("Ports can be specified only for the TCP or UDP protocol.", nameof(protocol));
            }

            if (isAllow && !hasApplication && !constrainsPorts)
                throw new ArgumentException("An allow rule requires an application path or at least one port.", nameof(applicationPath));
        }

        internal static void ValidatePort(int port, string paramName)
        {
            if ((port < 1) || (port > 65535))
                throw new ArgumentOutOfRangeException(paramName, "The port must be between 1 and 65535.");
        }

        internal static void ValidateTransportProtocol(int protocol, string paramName)
        {
            if ((protocol != ProtocolTcp) && (protocol != ProtocolUdp))
                throw new ArgumentException("The protocol must be TCP or UDP.", paramName);
        }

        // Returns true when the list names at least one specific port; a lone "*" is valid but constrains nothing.
        static bool ValidatePortList(string ports, string paramName)
        {
            bool specific = false;

            foreach (string part in ports.Split(','))
            {
                string token = part.Trim();

                if (token == "*")
                    continue;

                int dash = token.IndexOf('-');
                if (dash >= 0)
                {
                    if (!TryParsePort(token.Substring(0, dash), out int low) || !TryParsePort(token.Substring(dash + 1), out int high) || (low > high))
                        throw new ArgumentException("Invalid port range: " + token, paramName);
                }
                else if (!TryParsePort(token, out _))
                {
                    throw new ArgumentException("Invalid port: " + token, paramName);
                }

                specific = true;
            }

            return specific;
        }

        static bool TryParsePort(string value, out int port)
        {
            return int.TryParse(value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out port) && (port >= 1) && (port <= 65535);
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

        static void RestoreName(Action<string> setName, string originalName)
        {
            try
            {
                setName(originalName);
            }
            catch
            { }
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

            // The rule is renamed from here on, so any failure (verifying the name or removing) must put the original name back.
            try
            {
                if (!string.Equals(getName(), uniqueName, StringComparison.Ordinal))
                {
                    RestoreName(setName, originalName);
                    return false;
                }

                remove();
                return true;
            }
            catch
            {
                RestoreName(setName, originalName);
                return false;
            }
        }
    }
}
