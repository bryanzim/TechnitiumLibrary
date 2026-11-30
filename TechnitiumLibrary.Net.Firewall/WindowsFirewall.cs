/*
Technitium Library
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using NetFwTypeLib;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace TechnitiumLibrary.Net.Firewall
{
    public enum Protocol
    {
        Unknown = -1,
        ICMPv4 = 1,
        IGMP = 2,
        IPv4 = 4,
        TCP = 6,
        UDP = 17,
        IPv6 = 41,
        ANY = 256
    }

    public enum FirewallAction
    {
        Block = 0,
        Allow = 1
    }

    public enum InterfaceTypeFlags
    {
        All = 0,
        Lan = 1,
        Wireless = 2,
        RemoteAccess = 4
    }

    public enum Direction
    {
        Inbound = 0,
        Outbound = 1
    }

    public enum RuleStatus
    {
        DoesNotExists = 0,
        Disabled = 1,
        Allowed = 2,
        Blocked = 3
    }

    [SuppressMessage("Interoperability", "CA1416:Validate platform compatibility", Justification = "Designed for Windows Firewall")]
    public static class WindowsFirewall
    {
        public static void AddRuleVista(string name, string? description = null, FirewallAction action = FirewallAction.Allow, string? applicationPath = null, Protocol protocol = Protocol.ANY, string? localPorts = null, string? remotePorts = null, string? localAddresses = null, string? remoteAddresses = null, InterfaceTypeFlags interfaceType = InterfaceTypeFlags.All, bool enable = true, Direction direction = Direction.Inbound, bool edgeTraversal = false)
        {
            FirewallRuleSelection.ValidateNewRule(name, action == FirewallAction.Allow, applicationPath, (int)protocol, localPorts, remotePorts);

            INetFwRule firewallRule = (INetFwRule)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")!)!;

            firewallRule.Name = name;
            firewallRule.Description = description;
            firewallRule.ApplicationName = applicationPath;
            firewallRule.Enabled = enable;

            firewallRule.Protocol = (int)protocol;

            if (localPorts != null)
                firewallRule.LocalPorts = localPorts;
            if (remotePorts != null)
                firewallRule.RemotePorts = remotePorts;

            if (localAddresses != null)
                firewallRule.LocalAddresses = localAddresses;
            if (remoteAddresses != null)
                firewallRule.RemoteAddresses = remoteAddresses;

            switch (direction)
            {
                case Direction.Inbound:
                    firewallRule.Direction = NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN;
                    break;

                default:
                    firewallRule.Direction = NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT;
                    break;
            }

            firewallRule.EdgeTraversal = edgeTraversal;

            if (interfaceType == InterfaceTypeFlags.All)
                firewallRule.InterfaceTypes = "All";
            else
            {
                string interfaceTypeString = "";

                if ((interfaceType & InterfaceTypeFlags.Lan) > 0)
                    interfaceTypeString += ",Lan";

                if ((interfaceType & InterfaceTypeFlags.Wireless) > 0)
                    interfaceTypeString += ",Wireless";

                if ((interfaceType & InterfaceTypeFlags.RemoteAccess) > 0)
                    interfaceTypeString += ",RemoteAccess";

                if (interfaceTypeString.Length > 0)
                    firewallRule.InterfaceTypes = interfaceTypeString.Substring(1);
            }

            switch (action)
            {
                case FirewallAction.Allow:
                    firewallRule.Action = NET_FW_ACTION_.NET_FW_ACTION_ALLOW;
                    break;

                default:
                    firewallRule.Action = NET_FW_ACTION_.NET_FW_ACTION_BLOCK;
                    break;
            }

            firewallRule.Profiles = FirewallRuleSelection.Policy2AllProfiles;

            INetFwPolicy2 firewallPolicy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
            firewallPolicy.Rules.Add(firewallRule);
        }

        static bool FirewallRuleMatches(INetFwRule rule, string name, string applicationPath)
        {
            bool hasName = !string.IsNullOrEmpty(name);
            bool hasApplication = !string.IsNullOrEmpty(applicationPath);
            bool nameMatches = hasName && (rule.Name != null) && rule.Name.Equals(name, StringComparison.OrdinalIgnoreCase);
            bool applicationMatches = hasApplication && (rule.ApplicationName != null) && rule.ApplicationName.Equals(applicationPath, StringComparison.OrdinalIgnoreCase);

            if (hasName && hasApplication)
                return nameMatches && applicationMatches;

            return nameMatches || applicationMatches;
        }

        public static void RemoveRuleVista(string name, string applicationPath)
        {
            INetFwPolicy2 firewallPolicy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;

            List<INetFwRule> removeRules = new List<INetFwRule>(2);

            foreach (INetFwRule rule in firewallPolicy.Rules)
            {
                if (FirewallRuleSelection.MatchesManagedApplicationRule(
                        FirewallRuleMatches(rule, name, applicationPath),
                        rule.Enabled,
                        rule.Action == NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
                        rule.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN,
                        rule.LocalPorts,
                        rule.RemotePorts,
                        rule.LocalAddresses,
                        rule.RemoteAddresses))
                {
                    removeRules.Add(rule);
                }
            }

            foreach (INetFwRule rule in removeRules)
                TryRemoveRenamedRule(firewallPolicy, rule);
        }

        public static RuleStatus RuleExistsVista(string name, string applicationPath, Protocol protocol = Protocol.Unknown)
        {
            INetFwPolicy2 firewallPolicy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
            RuleStatus? disabled = null;
            RuleStatus? enabled = null;

            foreach (INetFwRule rule in firewallPolicy.Rules)
            {
                if (!FirewallRuleMatches(rule, name, applicationPath))
                    continue;

                // Same scope rule as RemoveRuleVista: a rule restricted to ports or addresses is unrelated policy.
                if (!FirewallRuleSelection.IsUnscopedRule(rule.LocalPorts, rule.RemotePorts, rule.LocalAddresses, rule.RemoteAddresses))
                    continue;

                if ((protocol != Protocol.Unknown) && (rule.Protocol != (int)protocol))
                    continue;

                // Prefer reporting an enabled inbound allow/block. Ignore unrelated directions.
                if (rule.Direction != NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN)
                    continue;

                if (rule.Enabled)
                {
                    // Windows applies block over allow; prefer Blocked when both exist.
                    RuleStatus status = (rule.Action == NET_FW_ACTION_.NET_FW_ACTION_BLOCK) ? RuleStatus.Blocked : RuleStatus.Allowed;
                    if ((enabled is null) || (status == RuleStatus.Blocked))
                        enabled = status;
                }
                else if (disabled is null)
                {
                    disabled = RuleStatus.Disabled;
                }
            }

            if (enabled.HasValue)
                return enabled.Value;

            if (disabled.HasValue)
                return disabled.Value;

            return RuleStatus.DoesNotExists;
        }

        public static void AddPort(string name, Protocol protocol, int port, bool enable)
        {
            FirewallRuleSelection.ValidateTransportProtocol((int)protocol, nameof(protocol));
            FirewallRuleSelection.ValidatePort(port, nameof(port));

            AddRuleVista(name, protocol: protocol, localPorts: port.ToString(CultureInfo.InvariantCulture), enable: enable);
        }

        public static void RemovePort(Protocol protocol, int port)
        {
            INetFwPolicy2 firewallPolicy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
            List<INetFwRule> removeRules = new List<INetFwRule>(2);

            foreach (INetFwRule rule in firewallPolicy.Rules)
            {
                if ((rule.Protocol == (int)protocol)
                    && FirewallRuleSelection.MatchesRemovablePortRule(
                        rule.LocalPorts,
                        port,
                        rule.Enabled,
                        rule.Action == NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
                        rule.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN,
                        rule.ApplicationName,
                        rule.RemotePorts,
                        rule.LocalAddresses,
                        rule.RemoteAddresses))
                {
                    removeRules.Add(rule);
                }
            }

            foreach (INetFwRule rule in removeRules)
                TryRemoveRenamedRule(firewallPolicy, rule);
        }

        public static bool PortExists(Protocol protocol, int port)
        {
            INetFwPolicy2 firewallPolicy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;

            foreach (INetFwRule rule in firewallPolicy.Rules)
            {
                if ((rule.Protocol == (int)protocol)
                    && FirewallRuleSelection.MatchesManagedPortRule(
                        rule.LocalPorts,
                        port,
                        rule.Enabled,
                        rule.Action == NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
                        rule.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN,
                        rule.ApplicationName,
                        rule.RemotePorts,
                        rule.LocalAddresses,
                        rule.RemoteAddresses))
                {
                    return true;
                }
            }

            return false;
        }

        // Rename then remove so a shared display name cannot delete unrelated rules. If rename fails, skip.
        // If remove fails after rename, restore the original name so a live allow rule is not left mangled.
        static void TryRemoveRenamedRule(INetFwPolicy2 firewallPolicy, INetFwRule rule)
        {
            string originalName = rule.Name;
            string uniqueName = FirewallRuleSelection.UniqueRuleName(originalName);
            FirewallRuleSelection.TryRemoveAfterRename(
                name => rule.Name = name,
                () => rule.Name,
                originalName,
                uniqueName,
                () => firewallPolicy.Rules.Remove(uniqueName));
        }

        public static void AddApplication(string name, string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("An application path is required.", nameof(path));

            AddRuleVista(name, applicationPath: path);
        }

        // Removes only the enabled inbound allow rules for the program that AddApplication creates: rules for the same path that are scoped to specific ports or addresses are left in place.
        public static void RemoveApplication(string path)
        {
            RemoveRuleVista(string.Empty, path);
        }

        public static RuleStatus ApplicationExists(string path)
        {
            return RuleExistsVista(string.Empty, path);
        }
    }
}
