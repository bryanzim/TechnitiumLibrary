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

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Net;
using System.Net.Mail;
using System.Net.Security;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Mail
{
    public class SmtpClientEx : SmtpClient
    {
        #region variables

        readonly static RemoteCertificateValidationCallback _existingServerCertificateValidationCallback;
        readonly static AsyncLocal<SmtpClientEx> _sendingClient = new AsyncLocal<SmtpClientEx>();
        // Process-wide default for tunnelled (proxy) connections; an instance can override it with IgnoreProxyCertificateErrors.
        static volatile bool _ignoreCertificateErrorsForProxy;

        readonly static FieldInfo _localHostName = typeof(SmtpClient).GetField("_clientDomain", BindingFlags.Instance | BindingFlags.NonPublic)!;
        IDnsClient? _dnsClient;
        NetProxy? _proxy;
        bool _smtpOverTls;
        string _host;
        int _port = 25;
        bool _ignoreCertificateErrors;
        bool? _ignoreProxyCertificateErrors;
        int _directDeliveryPort = 25;
        bool _allowPrivateMailExchangers;
        bool _allowPlaintextAuth;
        string _smtpTargetHost;

        TunnelProxy _tunnelProxy;
        bool _tunnelUsesSsl;
        bool _tunnelIgnoresCertificateErrors;
        NetProxy _tunnelProxyOwner;

        #endregion

        #region constructors

        static SmtpClientEx()
        {
            // System.Net.Mail.SmtpClient still reads this callback and passes it to SslStream.
#pragma warning disable SYSLIB0014
            _existingServerCertificateValidationCallback = ServicePointManager.ServerCertificateValidationCallback;
            ServicePointManager.ServerCertificateValidationCallback = ServerCertificateValidationCallback;
#pragma warning restore SYSLIB0014
        }

        public SmtpClientEx()
            : base()
        { }

        public SmtpClientEx(string host)
            : base()
        {
            _host = host;
            _port = 25;
        }

        public SmtpClientEx(string host, int port)
            : base()
        {
            _host = host;
            _port = port;
        }

        #endregion

        #region IDisposable

        private bool _disposed = false;

        protected override void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
                _tunnelProxy?.Dispose();

            _disposed = true;

            base.Dispose(disposing);
        }

        #endregion

        #region static

        private static bool ServerCertificateValidationCallback(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors sslPolicyErrors)
        {
            SmtpClientEx smtpClient = _sendingClient.Value;
            if (smtpClient is null)
                smtpClient = sender as SmtpClientEx;

            if (smtpClient is not null)
            {
                if (smtpClient._ignoreCertificateErrors)
                    return true;

                bool currentTunnel = IsCurrentSmtpTunnel(smtpClient, sender);

                // IP-connect sets SmtpClient.Host (base) to the address string, which triggers NameMismatch; allow it when the cert names _smtpTargetHost.
                // Do not use the hidden Host property (_host relay name); that is often a hostname even on IP connects.
                bool allowNameMismatch = currentTunnel || IPAddress.TryParse(((SmtpClient)smtpClient).Host, out _);
                if (AcceptSmtpCertificate(sslPolicyErrors, allowNameMismatch, smtpClient._smtpTargetHost, certificate))
                    return true;

                return AcceptProxyTunnelChainErrors(currentTunnel, smtpClient._ignoreProxyCertificateErrors, _ignoreCertificateErrorsForProxy, sslPolicyErrors, certificate, smtpClient._smtpTargetHost);
            }

            if (_existingServerCertificateValidationCallback != null)
                return _existingServerCertificateValidationCallback(sender, certificate, chain, sslPolicyErrors);

            return sslPolicyErrors == SslPolicyErrors.None;
        }

        // The per-client setting wins over the process-wide default. Chain errors stay optional; a certificate that does not name the SMTP host never is.
        internal static bool AcceptProxyTunnelChainErrors(bool currentTunnel, bool? instanceSetting, bool processDefault, SslPolicyErrors errors, X509Certificate cert, string targetHost)
        {
            if (!currentTunnel || !(instanceSetting ?? processDefault))
                return false;

            if ((errors == SslPolicyErrors.None) || (errors == SslPolicyErrors.RemoteCertificateNameMismatch))
                return false;

            return CertificateMatchesHost(cert, targetHost);
        }

        static bool IsCurrentSmtpTunnel(SmtpClientEx smtpClient, object sender)
        {
            if ((smtpClient._tunnelProxy is null) || (sender is not SslStream sslStream))
                return false;

            if (!IPAddress.TryParse(sslStream.TargetHostName, out IPAddress address))
                return false;

            return address.Equals(smtpClient._tunnelProxy.TunnelEndPoint.Address);
        }

        internal static bool AcceptSmtpCertificate(SslPolicyErrors errors, bool allowNameMismatchForTargetHost, string targetHost, X509Certificate cert)
        {
            // Hostname connect: SmtpClient already bound SNI/Host to the mail name.
            if (!allowNameMismatchForTargetHost)
                return errors == SslPolicyErrors.None;

            // IP-connect / tunnel: Host is an address, so NameMismatch is expected; still require the
            // certificate to name _smtpTargetHost (including when errors is None for an IP SAN).
            if ((errors != SslPolicyErrors.None) && (errors != SslPolicyErrors.RemoteCertificateNameMismatch))
                return false;

            return CertificateMatchesHost(cert, targetHost);
        }

        static bool CertificateMatchesHost(X509Certificate cert, string targetHost)
        {
            if ((cert is null) || string.IsNullOrEmpty(targetHost))
                return false;

            X509Certificate2 certificate = cert as X509Certificate2;
            bool owned = false;

            if (certificate is null)
            {
                certificate = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                owned = true;
            }

            try
            {
                return certificate.MatchesHostname(targetHost);
            }
            catch (ArgumentException)
            {
                return false;
            }
            finally
            {
                if (owned)
                    certificate.Dispose();
            }
        }

        #endregion

        #region public

        public void SetRandomLocalHostName()
        {
            Span<byte> buffer = stackalloc byte[4];
            RandomNumberGenerator.Fill(buffer);

            LocalHostName = Convert.ToHexString(buffer);
        }

        public new void Send(string from, string recipients, string subject, string body)
        {
            Send(new MailMessage(from, recipients, subject, body));
        }

        public new void Send(MailMessage message)
        {
            SendMailAsync(message).Sync();
        }

        public new void SendAsync(string from, string recipients, string subject, string body, object userToken)
        {
            throw new NotSupportedException();
        }

        public new void SendAsync(MailMessage message, object userToken)
        {
            throw new NotSupportedException();
        }

        sealed class RecipientGroup
        {
            public readonly List<MailAddress> To = new List<MailAddress>();
            public readonly List<MailAddress> Cc = new List<MailAddress>();
            public readonly List<MailAddress> Bcc = new List<MailAddress>();
        }

        public new async Task SendMailAsync(MailMessage message)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            SmtpClientEx previous = _sendingClient.Value;
            _sendingClient.Value = this;

            try
            {
                if ((message.To.Count == 0) && (message.CC.Count == 0) && (message.Bcc.Count == 0))
                    throw new ArgumentException("Message does not contain receipent email address.");

                if (DeliveryMethod != SmtpDeliveryMethod.Network)
                {
                    await base.SendMailAsync(message);
                    return;
                }

                if (string.IsNullOrEmpty(_host))
                {
                    await SendToRecipientDomainsAsync(message);
                    return;
                }

                EnsureCredentialsAllowed(Credentials, _smtpOverTls || EnableSsl, _allowPlaintextAuth);

                // Explicit relay Host is operator-configured; do not apply MX private-address SSRF policy.
                await DeliverAsync(message, _host, _port, allowPrivateHost: true);
            }
            finally
            {
                _sendingClient.Value = previous;
            }
        }

        async Task SendToRecipientDomainsAsync(MailMessage message)
        {
            if (_dnsClient == null)
            {
                // When a proxy is set, do not fall back to the empty DnsClient (system DNS) path alone —
                // prefer well-known recursive resolvers that the proxy can reach.
                _dnsClient = (_proxy is null)
                    ? new DnsClient()
                    : new DnsClient(new[] { IPAddress.Parse("1.1.1.1"), IPAddress.Parse("1.0.0.1") }) { Proxy = _proxy };
            }

            Dictionary<string, RecipientGroup> groups = new Dictionary<string, RecipientGroup>(StringComparer.OrdinalIgnoreCase);

            foreach (MailAddress address in message.To)
                AddRecipient(groups, address, 0);

            foreach (MailAddress address in message.CC)
                AddRecipient(groups, address, 1);

            foreach (MailAddress address in message.Bcc)
                AddRecipient(groups, address, 2);

            ICredentialsByHost savedCredentials = Credentials;
            Credentials = null;
            List<Exception> failures = new List<Exception>();

            try
            {
                foreach (KeyValuePair<string, RecipientGroup> item in groups)
                {
                    // To and CC stay in place so the message headers still name every recipient.
                    // The first pass over each collection is the SMTP envelope for this domain only.
                    using (InstallDomainEnvelope(message, item.Key))
                    {
                        try
                        {
                            int envelopeRecipients = item.Value.To.Count + item.Value.Cc.Count + item.Value.Bcc.Count;
                            await DeliverToDomainAsync(message, item.Key, envelopeRecipients);
                        }
                        catch (Exception ex)
                        {
                            failures.Add(ex);
                        }
                    }
                }
            }
            finally
            {
                Credentials = savedCredentials;
            }

            if (failures.Count == 1)
                ExceptionDispatchInfo.Capture(failures[0]).Throw();

            if (failures.Count > 1)
                throw new AggregateException("SMTP delivery failed for one or more recipient domains.", failures);
        }

        static readonly FieldInfo _collectionItems = typeof(Collection<MailAddress>).GetField("items", BindingFlags.Instance | BindingFlags.NonPublic);

        internal static IDisposable InstallDomainEnvelope(MailMessage message, string domain)
        {
            if ((_collectionItems == null) || (message == null))
                throw new InvalidOperationException("SMTP recipient collections cannot be split into headers and an envelope.");

            DomainEnvelopeScope to = new DomainEnvelopeScope(message.To, domain);
            DomainEnvelopeScope cc = new DomainEnvelopeScope(message.CC, domain);
            DomainEnvelopeScope bcc = new DomainEnvelopeScope(message.Bcc, domain);
            return new DomainEnvelopeScopeSet(to, cc, bcc);
        }

        static void AddRecipient(Dictionary<string, RecipientGroup> groups, MailAddress address, int field)
        {
            if ((address is null) || string.IsNullOrEmpty(address.Host))
                throw new ArgumentException("Message does not contain receipent email address.");

            if (!groups.TryGetValue(address.Host, out RecipientGroup group))
            {
                group = new RecipientGroup();
                groups.Add(address.Host, group);
            }

            switch (field)
            {
                case 0:
                    group.To.Add(address);
                    break;

                case 1:
                    group.Cc.Add(address);
                    break;

                default:
                    group.Bcc.Add(address);
                    break;
            }
        }

        async Task DeliverToDomainAsync(MailMessage message, string domain, int envelopeRecipients)
        {
            IReadOnlyList<string> mxDomains = await Dns.DnsClient.ResolveMXAsync(_dnsClient, domain);
            if (mxDomains.Count == 0)
            {
                await DeliverToMailExchangerAsync(message, domain);
                return;
            }

            foreach (string mxDomain in mxDomains)
            {
                if (IsNullMailExchanger(mxDomain))
                    throw new SmtpException("The domain does not accept mail: " + domain);
            }

            Exception lastError = null;
            int attempts = 0;

            foreach (string mxDomain in mxDomains)
            {
                if (attempts >= MaxMailExchangerAttempts)
                    break;

                attempts++;

                try
                {
                    await DeliverToMailExchangerAsync(message, mxDomain);
                    return;
                }
                catch (Exception ex)
                {
                    if (!ShouldTryNextMailExchanger(ex, envelopeRecipients))
                        throw;

                    lastError = ex;
                }
            }

            throw lastError;
        }

        // Under a proxy, hostnames are not resolved locally (avoid DNS leak); only hostname policy is applied and DeliverAsync passes DomainEndPoint.
        async Task DeliverToMailExchangerAsync(MailMessage message, string mailExchangerHost)
        {
            IPAddress connectAddress = null;
            if (ShouldResolveMailExchangerLocally(_proxy, mailExchangerHost))
                connectAddress = await ResolveAllowedMailExchangerAsync(mailExchangerHost, AllowPrivateMailExchangers);
            else
                EnsureMailExchangerHostAllowedWithoutResolve(mailExchangerHost, AllowPrivateMailExchangers);

            await DeliverAsync(message, mailExchangerHost, _directDeliveryPort, connectAddress);
        }

        internal static bool ShouldResolveMailExchangerLocally(NetProxy? proxy, string host)
        {
            if (proxy is null)
                return true;

            if (string.IsNullOrWhiteSpace(host))
                return true;

            if (IPAddress.TryParse(host.Trim().TrimEnd('.'), out _))
                return true;

            // A bypassed destination is connected directly (not through the proxy), so the SSRF filter must run locally.
            return IsMailExchangerBypassed(proxy, host);
        }

        // NetProxy connects bypassed destinations directly and without any host policy; those must be resolved and filtered here.
        internal static bool IsMailExchangerBypassed(NetProxy? proxy, string host)
        {
            if ((proxy is null) || string.IsNullOrWhiteSpace(host))
                return false;

            string trimmed = host.Trim().TrimEnd('.');

            try
            {
                if (IPAddress.TryParse(trimmed, out IPAddress? address))
                    return proxy.IsBypassed(new IPEndPoint(address, 0));

                return proxy.IsBypassed(new DomainEndPoint(trimmed, 0));
            }
            catch (Exception)
            {
                return false;
            }
        }

        internal static void EnsureMailExchangerHostAllowedWithoutResolve(string host, bool allowPrivate)
        {
            if (allowPrivate)
                return;

            if (!IsAllowedMailExchangerHost(host))
                throw new SmtpException("The mail exchanger host is not allowed: " + host);

            //the proxy resolves the name remotely, so the resolved-address filter cannot run: reject names that denote the local machine/network, a metadata service, or a wildcard-DNS embedded private/metadata address
            if (!IPAddress.TryParse(host.Trim().TrimEnd('.'), out _) && HttpProxyServer.IsLocalDestination(host))
                throw new SmtpException("The mail exchanger host is not allowed: " + host);
        }

        // Credentials are sent in the clear unless the channel is TLS; refuse unless the caller explicitly opted in.
        internal static void EnsureCredentialsAllowed(ICredentialsByHost? credentials, bool tls, bool allowPlaintextAuth)
        {
            if ((credentials is not null) && !tls && !allowPlaintextAuth)
                throw new InvalidOperationException("SMTP credentials would be sent without TLS. Enable SmtpOverTls or EnableSsl, or set AllowPlaintextAuth to accept cleartext authentication.");
        }

        internal const int MaxMailExchangerAttempts = 5;

        internal static bool IsNullMailExchanger(string exchange)
        {
            if (string.IsNullOrWhiteSpace(exchange))
                return true;

            string name = exchange.Trim().TrimEnd('.');
            return name.Length == 0;
        }

        // Direct delivery must not follow MX targets into loopback/private space (SMTP SSRF).
        internal static bool IsAllowedMailExchangerHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            if (host.Length == 0)
                return false;

            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
                return false;

            if (IPAddress.TryParse(host, out IPAddress address))
                return AreMailExchangerAddressesAllowed(new[] { address });

            return true; // hostname; resolve before connecting
        }

        internal static bool AreMailExchangerAddressesAllowed(IEnumerable<IPAddress> addresses)
        {
            if (addresses is null)
                return false;

            bool sawAddress = false;
            foreach (IPAddress address in addresses)
            {
                if (address is null)
                    continue;

                sawAddress = true;
                if (NetUtilities.IsPrivateIP(address))
                    return false;
            }

            return sawAddress;
        }

        internal static async Task EnsureMailExchangerAllowedAsync(string host, bool allowPrivate)
        {
            await ResolveAllowedMailExchangerAsync(host, allowPrivate);
        }

        // Resolve once, validate, and return the address that must be used for the connect (prevents DNS rebinding).
        internal static async Task<IPAddress> ResolveAllowedMailExchangerAsync(string host, bool allowPrivate)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new SmtpException("The mail exchanger host is not allowed.");

            string trimmed = host.Trim().TrimEnd('.');

            if (IPAddress.TryParse(trimmed, out IPAddress literal))
            {
                if (!allowPrivate && !AreMailExchangerAddressesAllowed(new[] { literal }))
                    throw new SmtpException("The mail exchanger host is not allowed: " + host);

                return literal;
            }

            if (!allowPrivate && !IsAllowedMailExchangerHost(trimmed))
                throw new SmtpException("The mail exchanger host is not allowed: " + host);

            IPAddress[] addresses;
            try
            {
                addresses = await System.Net.Dns.GetHostAddressesAsync(trimmed);
            }
            catch (Exception ex)
            {
                throw new SmtpException("Failed to resolve mail exchanger host: " + host, ex);
            }

            if (allowPrivate)
            {
                if ((addresses is null) || (addresses.Length == 0) || (addresses[0] is null))
                    throw new SmtpException("Failed to resolve mail exchanger host: " + host);

                return addresses[0];
            }

            if (!AreMailExchangerAddressesAllowed(addresses))
                throw new SmtpException("The mail exchanger host is not allowed: " + host);

            foreach (IPAddress address in addresses)
            {
                if ((address is not null) && !NetUtilities.IsPrivateIP(address))
                    return address;
            }

            throw new SmtpException("The mail exchanger host is not allowed: " + host);
        }

        internal static bool ShouldTryNextMailExchanger(Exception exception, int recipientCount)
        {
            if (exception == null)
                return false;

            int rejected = RejectedRecipientCount(exception);
            if (rejected > 0)
                return (recipientCount > 0) && (rejected >= recipientCount);

            return true;
        }

        static int RejectedRecipientCount(Exception exception)
        {
            SmtpFailedRecipientsException many = exception as SmtpFailedRecipientsException;
            if (many != null)
                return ((many.InnerExceptions == null) || (many.InnerExceptions.Length == 0)) ? 1 : many.InnerExceptions.Length;

            if (exception is SmtpFailedRecipientException)
                return 1;

            return 0;
        }

        async Task DeliverAsync(MailMessage message, string host, int port, IPAddress connectAddress = null, bool allowPrivateHost = false)
        {
            // Certificate checks use the SMTP hostname; the socket connects to the already-validated address.
            _smtpTargetHost = host;

            // A proxy-bypassed destination is connected directly, so it is resolved, filtered, and dialed by validated IP without the proxy.
            NetProxy proxy = IsMailExchangerBypassed(_proxy, host) ? null : _proxy;

            if (connectAddress is null)
            {
                // When a proxy is configured, skip local DNS for hostnames so the name does not leak past Tor/SOCKS.
                if ((proxy is not null) && !IPAddress.TryParse(host.Trim().TrimEnd('.'), out _))
                    connectAddress = null; // tunnel via DomainEndPoint below
                else
                    connectAddress = await ResolveAllowedMailExchangerAsync(host, AllowPrivateMailExchangers || allowPrivateHost);
            }

            if ((proxy == null) && !_smtpOverTls)
            {
                base.Host = connectAddress.ToString();
                base.Port = port;
            }
            else if (connectAddress is null)
            {
                await EnsureTunnelAsync(new DomainEndPoint(host, port), _smtpOverTls, _ignoreCertificateErrors, proxy);
            }
            else
            {
                await EnsureTunnelAsync(new IPEndPoint(connectAddress, port), _smtpOverTls, _ignoreCertificateErrors, proxy);
            }

            await base.SendMailAsync(message);
        }

        async Task EnsureTunnelAsync(EndPoint remoteEP, bool useSsl, bool ignoreCertificateErrors, NetProxy proxy)
        {
            bool sameTunnel = (_tunnelProxy != null)
                && !_tunnelProxy.IsBroken
                && _tunnelProxy.RemoteEndPoint.Equals(remoteEP)
                && (_tunnelUsesSsl == useSsl)
                && (_tunnelIgnoresCertificateErrors == ignoreCertificateErrors)
                && ReferenceEquals(_tunnelProxyOwner, proxy);

            if (!sameTunnel)
            {
                if (_tunnelProxy != null)
                {
                    _tunnelProxy.Dispose();
                    _tunnelProxy = null;
                }

                if (proxy == null)
                    _tunnelProxy = await TunnelProxy.CreateTunnelProxyAsync(remoteEP, useSsl, ignoreCertificateErrors, _smtpTargetHost);
                else
                    _tunnelProxy = await proxy.CreateTunnelProxyAsync(remoteEP, useSsl, ignoreCertificateErrors, _smtpTargetHost);

                _tunnelUsesSsl = useSsl;
                _tunnelIgnoresCertificateErrors = ignoreCertificateErrors;
                _tunnelProxyOwner = proxy;
            }

            // SmtpClient connects to the tunnel address. Prefer an explicit DomainEndPoint host for certs;
            // otherwise keep the caller-provided _smtpTargetHost (hostname before IP connect).
            if (remoteEP is DomainEndPoint domainEndPoint)
                _smtpTargetHost = domainEndPoint.Address;

            base.Host = _tunnelProxy.TunnelEndPoint.Address.ToString();
            base.Port = _tunnelProxy.TunnelEndPoint.Port;
        }

        public new Task SendMailAsync(string from, string recipients, string subject, string body)
        {
            return SendMailAsync(new MailMessage(from, recipients, subject, body));
        }

        #endregion

        sealed class DomainEnvelopeScope : IDisposable
        {
            readonly MailAddressCollection _collection;
            readonly IList<MailAddress> _original;

            public DomainEnvelopeScope(MailAddressCollection collection, string domain)
            {
                _collection = collection;
                _original = (IList<MailAddress>)_collectionItems.GetValue(collection);
                _collectionItems.SetValue(collection, new DomainEnvelopeList(_original, domain));
            }

            public void Dispose()
            {
                _collectionItems.SetValue(_collection, _original);
            }
        }

        sealed class DomainEnvelopeScopeSet : IDisposable
        {
            readonly DomainEnvelopeScope _to;
            readonly DomainEnvelopeScope _cc;
            readonly DomainEnvelopeScope _bcc;

            public DomainEnvelopeScopeSet(DomainEnvelopeScope to, DomainEnvelopeScope cc, DomainEnvelopeScope bcc)
            {
                _to = to;
                _cc = cc;
                _bcc = bcc;
            }

            public void Dispose()
            {
                _to.Dispose();
                _cc.Dispose();
                _bcc.Dispose();
            }
        }

        // SmtpClient reads each recipient collection once to build RCPT TO, then again while writing headers.
        // The first pass is limited to this domain. Later passes return the original addresses so To and CC stay intact.
        sealed class DomainEnvelopeList : IList<MailAddress>
        {
            readonly IList<MailAddress> _headers;
            readonly MailAddress[] _envelope;
            int _consecutiveCounts;
            bool _envelopeComplete;

            public DomainEnvelopeList(IList<MailAddress> headers, string domain)
            {
                _headers = headers;
                List<MailAddress> envelope = new List<MailAddress>();

                foreach (MailAddress address in headers)
                {
                    if ((address != null) && address.Host.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        envelope.Add(address);
                }

                _envelope = envelope.ToArray();
            }

            IReadOnlyList<MailAddress> Active
            {
                get { return _envelopeComplete ? (IReadOnlyList<MailAddress>)_headers : _envelope; }
            }

            public MailAddress this[int index]
            {
                get
                {
                    _consecutiveCounts = 0;
                    return Active[index];
                }
                set { throw new NotSupportedException(); }
            }

            public int Count
            {
                get
                {
                    _consecutiveCounts++;

                    if (!_envelopeComplete && (_consecutiveCounts >= 2))
                        _envelopeComplete = true;

                    return Active.Count;
                }
            }

            public bool IsReadOnly
            { get { return true; } }

            public void Add(MailAddress item) { throw new NotSupportedException(); }
            public void Clear() { throw new NotSupportedException(); }
            public bool Contains(MailAddress item) { return IndexOf(item) >= 0; }
            public void CopyTo(MailAddress[] array, int arrayIndex) { throw new NotSupportedException(); }

            public IEnumerator<MailAddress> GetEnumerator()
            {
                for (int i = 0; i < Count; i++)
                    yield return this[i];
            }

            public int IndexOf(MailAddress item)
            {
                IReadOnlyList<MailAddress> active = Active;

                for (int i = 0; i < active.Count; i++)
                {
                    if (ReferenceEquals(active[i], item) || ((item != null) && item.Equals(active[i])))
                        return i;
                }

                return -1;
            }

            public void Insert(int index, MailAddress item) { throw new NotSupportedException(); }
            public bool Remove(MailAddress item) { throw new NotSupportedException(); }
            public void RemoveAt(int index) { throw new NotSupportedException(); }

            System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator()
            {
                return GetEnumerator();
            }
        }

        #region properties

        public string? LocalHostName
        {
            get
            {
                if (_localHostName == null)
                    return null;

                return _localHostName.GetValue(this) as string;
            }
            set
            {
                if (value is not null)
                    ValidateLocalHostName(value);

                _localHostName.SetValue(this, value);
            }
        }

        internal static void ValidateLocalHostName(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                throw new ArgumentException("Local host name must not be empty.", nameof(value));

            if (HasSmtpLineBreak(value) || (value.IndexOfAny(new char[] { ' ', '\t' }) >= 0))
                throw new ArgumentException("Local host name must not contain whitespace or line breaks.", nameof(value));

            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if ((c <= 0x20) || (c == 0x7F) || (c > 0x7F))
                    throw new ArgumentException("Local host name must be printable ASCII without control characters.", nameof(value));
            }
        }

        static bool HasSmtpLineBreak(string value)
        {
            return value.IndexOfAny(new char[] { '\r', '\n' }) >= 0;
        }

        public IDnsClient? DnsClient
        {
            get { return _dnsClient; }
            set { _dnsClient = value; }
        }

        internal int DirectDeliveryPort
        {
            get { return _directDeliveryPort; }
            set { _directDeliveryPort = value; }
        }

        // When false (default), direct delivery refuses loopback/private MX literals and localhost names.
        public bool AllowPrivateMailExchangers
        {
            get { return _allowPrivateMailExchangers; }
            set { _allowPrivateMailExchangers = value; }
        }

        public NetProxy Proxy
        {
            get { return _proxy; }
            set { _proxy = value; }
        }

        // Credentials are refused without TLS (SmtpOverTls or EnableSsl) unless this is set.
        public bool AllowPlaintextAuth
        {
            get { return _allowPlaintextAuth; }
            set { _allowPlaintextAuth = value; }
        }

        public bool SmtpOverTls
        {
            get { return _smtpOverTls; }
            set { _smtpOverTls = value; }
        }

        public new string? Host
        {
            get { return _host; }
            set { _host = value; }
        }

        public new int Port
        {
            get { return _port; }
            set { _port = value; }
        }

        public bool IgnoreCertificateErrors
        {
            get { return _ignoreCertificateErrors; }
            set { _ignoreCertificateErrors = value; }
        }

        /// <summary>
        /// Instance setting that lets this client accept a certificate chain error (never a certificate that does not name the SMTP host) on its proxy tunnel.
        /// <c>null</c> (the default) uses the process-wide <see cref="IgnoreCertificateErrorsForProxy"/> value. Prefer this over the static value so one client
        /// cannot weaken certificate validation for every other client in the process.
        /// </summary>
        public bool? IgnoreProxyCertificateErrors
        {
            get { return _ignoreProxyCertificateErrors; }
            set { _ignoreProxyCertificateErrors = value; }
        }

        /// <summary>
        /// Process-wide default for <see cref="IgnoreProxyCertificateErrors"/>. It applies to every <see cref="SmtpClientEx"/> in the process that has no instance value,
        /// so it should stay <c>false</c> unless every client in the process needs it.
        /// </summary>
        public static bool IgnoreCertificateErrorsForProxy
        {
            get { return _ignoreCertificateErrorsForProxy; }
            set { _ignoreCertificateErrorsForProxy = value; }
        }

        #endregion
    }
}
