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
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Http.Client
{
    public enum HttpClientNetworkType
    {
        Default = 0,
        IPv4Only = 1,
        IPv6Only = 2,
        PreferIPv6 = 3
    }

    //The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance (RFC 7671)
    //https://datatracker.ietf.org/doc/rfc7671/

    /// <remarks>
    /// Destination filtering: by default this handler refuses to dial a private, loopback, link-local, CGNAT, multicast, reserved or cloud
    /// metadata address (see <see cref="NetUtilities.IsPrivateIP"/>), whether the address was written in the URL or returned by DNS. The check runs
    /// in the connect callback, so it applies to every connection including each hop of an automatic redirect. A hostname that resolves to a mix of
    /// public and non-public addresses is dialed using only its public addresses. Set <see cref="AllowPrivateDestinations"/> to <c>true</c> only
    /// for trusted callers that must reach internal hosts.
    /// Redirects: the inner <see cref="SocketsHttpHandler"/> keeps its default <c>AllowAutoRedirect = true</c> because existing callers
    /// (downloads, update checks) depend on following redirects. Redirects cannot reach non-public addresses unless
    /// <see cref="AllowPrivateDestinations"/> is enabled; callers that enable it for untrusted URLs should set
    /// <c>InnerHandler.AllowAutoRedirect = false</c> and validate each Location themselves.
    /// </remarks>
    public sealed class HttpClientNetworkHandler : DelegatingHandler
    {
        #region variables

        static bool _publicIpv6Available;
        static DateTime _publicIpv6AvailableLastCheckedOn;
        const int PUBLIC_IPv6_CHECK_FREQUENCY = 300000;

        readonly SocketsHttpHandler _innerHandler;

        // Guards the settings below and the lazily created default DnsClient, which is built from NetworkType and Proxy.
        readonly object _stateLock = new object();

        HttpClientNetworkType _networkType = HttpClientNetworkType.Default;
        IDnsClient? _dnsClient; //caller supplied
        DnsClient? _defaultDnsClient; //created on demand; dropped whenever NetworkType, Proxy, or DnsClient changes
        NetProxy? _proxy;
        bool _enableDANE;
        bool _allowPrivateDestinations;

        #endregion

        #region constructor

        public HttpClientNetworkHandler()
            : base(new SocketsHttpHandler())
        {
            _innerHandler = (base.InnerHandler as SocketsHttpHandler)!;

            _innerHandler.EnableMultipleHttp2Connections = true;
            _innerHandler.AutomaticDecompression = DecompressionMethods.All;

            // Without this, SocketsHttpHandler picks up the system/environment proxy and ConnectCallback would
            // dial that proxy instead of the destination, bypassing the configured NetProxy and DNS handling.
            _innerHandler.UseProxy = false;

            _innerHandler.ConnectCallback = ConnectCallback;
        }

        #endregion

        #region static

        public static HttpClientNetworkType GetNetworkType(IPv6Mode ipv6Mode)
        {
            switch (ipv6Mode)
            {
                case IPv6Mode.Enabled:
                    return HttpClientNetworkType.Default;

                case IPv6Mode.Preferred:
                    return HttpClientNetworkType.PreferIPv6;

                default:
                    return HttpClientNetworkType.IPv4Only;
            }
        }

        public static IPv6Mode GetIPv6Mode(HttpClientNetworkType networkType)
        {
            switch (networkType)
            {
                case HttpClientNetworkType.IPv4Only:
                    return IPv6Mode.Disabled;

                case HttpClientNetworkType.IPv6Only:
                case HttpClientNetworkType.PreferIPv6:
                    return IPv6Mode.Preferred;

                default:
                    return IsPublicIPv6Available() ? IPv6Mode.Enabled : IPv6Mode.Disabled;
            }
        }

        internal static string GetSslTargetHost(string hostHeader, string dnsEndPointHost)
        {
            if (!string.IsNullOrEmpty(dnsEndPointHost))
                return dnsEndPointHost;

            if (string.IsNullOrEmpty(hostHeader))
                return hostHeader;

            if (hostHeader[0] == '[')
            {
                int endBracket = hostHeader.IndexOf(']');
                if (endBracket > 1)
                {
                    // The address ends at ']'. A following ":port" is removed only when the port is numeric.
                    if ((endBracket < hostHeader.Length - 1) && !IsNumericPortSuffix(hostHeader, endBracket))
                        return hostHeader;

                    return hostHeader.Substring(1, endBracket - 1);
                }
            }

            int colon = hostHeader.LastIndexOf(':');
            if (colon > 0)
            {
                string name = hostHeader.Substring(0, colon);
                if ((name.IndexOf(':') < 0) && IsNumericPort(hostHeader.Substring(colon + 1)))
                    return name;
            }

            return hostHeader;
        }

        static bool IsNumericPortSuffix(string hostHeader, int endBracket)
        {
            if ((endBracket + 2 > hostHeader.Length) || (hostHeader[endBracket + 1] != ':'))
                return false;

            return IsNumericPort(hostHeader.Substring(endBracket + 2));
        }

        static bool IsNumericPort(string port)
        {
            if (string.IsNullOrEmpty(port))
                return false;

            for (int i = 0; i < port.Length; i++)
            {
                if ((port[i] < '0') || (port[i] > '9'))
                    return false;
            }

            return true;
        }

        #endregion

        #region private

        private async ValueTask<Stream> ConnectCallback(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
        {
            if (_innerHandler.UseProxy && (_innerHandler.Proxy is not null))
                throw new NotSupportedException("Proxy is not supported at SocketsHttpHandler level.");

            NetProxy? proxy = Proxy;
            bool enableDane = EnableDANE;

            bool allowPrivateDestinations = AllowPrivateDestinations;

            DnsResolutionResult dnsResult = await ResolveAddressesAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, cancellationToken);

            IPAddress[] destinations = FilterDestinationAddresses(context.DnsEndPoint.Host, dnsResult.Addresses, allowPrivateDestinations);
            IDisposable disposeOnFailure = null;

            try
            {
                Socket socket;

                if (proxy is null)
                {
                    socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                    disposeOnFailure = socket;
                    socket.NoDelay = true;

                    await socket.ConnectAsync(destinations, context.DnsEndPoint.Port, cancellationToken);
                }
                else
                {
                    socket = await proxy.ConnectAsync(destinations, context.DnsEndPoint.Port, cancellationToken);
                    disposeOnFailure = socket;
                }

                Stream stream = new NetworkStream(socket, true);
                disposeOnFailure = stream;

                if (!context.InitialRequestMessage.RequestUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
                    return stream;

                SslClientAuthenticationOptions sslOptions = new SslClientAuthenticationOptions();

                sslOptions.AllowRenegotiation = _innerHandler.SslOptions.AllowRenegotiation;
                sslOptions.AllowTlsResume = _innerHandler.SslOptions.AllowTlsResume;
                sslOptions.LocalCertificateSelectionCallback = _innerHandler.SslOptions.LocalCertificateSelectionCallback;

                // SNI and PKIX use the URL host. A secure CNAME changes only the TLSA lookup name.
                if (!string.IsNullOrEmpty(_innerHandler.SslOptions.TargetHost))
                    sslOptions.TargetHost = _innerHandler.SslOptions.TargetHost;
                else
                    sslOptions.TargetHost = GetSslTargetHost(context.InitialRequestMessage.Headers.Host, context.DnsEndPoint.Host);

                if (enableDane && (dnsResult.TlsaRecords is not null) && (dnsResult.TlsaRecords.Count > 0))
                {
                    sslOptions.RemoteCertificateValidationCallback += delegate (object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors sslPolicyErrors)
                    {
                        if ((certificate is null) || (chain is null))
                            return false;

                        if (certificate is not X509Certificate2 certificate2)
                            certificate2 = new X509Certificate2(certificate);

                        ValidateDane(certificate2, chain, sslPolicyErrors, dnsResult.TlsaRecords);

                        if (_innerHandler.SslOptions.RemoteCertificateValidationCallback is not null)
                        {
                            if (!_innerHandler.SslOptions.RemoteCertificateValidationCallback(sender, certificate, chain, sslPolicyErrors))
                                return false; //validation failed by user callback
                        }

                        return true;
                    };
                }
                else
                {
                    sslOptions.RemoteCertificateValidationCallback = _innerHandler.SslOptions.RemoteCertificateValidationCallback;
                }

                if (_innerHandler.SslOptions.ApplicationProtocols is not null)
                    sslOptions.ApplicationProtocols = _innerHandler.SslOptions.ApplicationProtocols;
                else if (context.InitialRequestMessage.Version == HttpVersion.Version20)
                    sslOptions.ApplicationProtocols = [SslApplicationProtocol.Http2];

                sslOptions.ClientCertificates = _innerHandler.SslOptions.ClientCertificates;
                sslOptions.ClientCertificateContext = _innerHandler.SslOptions.ClientCertificateContext;
                sslOptions.CertificateRevocationCheckMode = _innerHandler.SslOptions.CertificateRevocationCheckMode;
                sslOptions.EncryptionPolicy = _innerHandler.SslOptions.EncryptionPolicy;
                sslOptions.EnabledSslProtocols = _innerHandler.SslOptions.EnabledSslProtocols;
                sslOptions.CipherSuitesPolicy = _innerHandler.SslOptions.CipherSuitesPolicy;
                sslOptions.CertificateChainPolicy = _innerHandler.SslOptions.CertificateChainPolicy;

                SslStream sslStream = new SslStream(stream);
                disposeOnFailure = sslStream;

                await sslStream.AuthenticateAsClientAsync(sslOptions, cancellationToken);

                return sslStream;
            }
            catch
            {
                if (disposeOnFailure is not null)
                {
                    try
                    {
                        disposeOnFailure.Dispose();
                    }
                    catch
                    { }
                }

                throw;
            }
        }

        // Drops every non-public address unless the caller opted in. Throws when nothing dialable is left so a private/metadata/loopback
        // destination (or a hostname that resolves only to such addresses) is refused before any socket is created.
        internal static IPAddress[] FilterDestinationAddresses(string host, IPAddress[] addresses, bool allowPrivateDestinations)
        {
            if (allowPrivateDestinations)
                return addresses;

            List<IPAddress> allowed = new List<IPAddress>(addresses.Length);

            foreach (IPAddress address in addresses)
            {
                if (!IsNonPublicDestination(address))
                    allowed.Add(address);
            }

            if (allowed.Count == 0)
                throw new HttpRequestException("HttpClientNetworkHandler refused to connect to a private, loopback, link-local or otherwise non-public address for host: " + host + ". Set AllowPrivateDestinations to allow it.");

            return allowed.ToArray();
        }

        static bool IsNonPublicDestination(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (address.ScopeId != 0)
                    return true; //scoped (link-local) address
            }
            else if (address.AddressFamily != AddressFamily.InterNetwork)
            {
                return true; //unknown family is never treated as public
            }

            return NetUtilities.IsPrivateIP(address);
        }

        internal readonly record struct ResolverState(HttpClientNetworkType NetworkType, bool EnableDane, IDnsClient? DnsClient);

        // Takes the settings and the DNS client together under one lock. The default client is created at most once per
        // NetworkType/Proxy configuration, so concurrent first requests share it and a changed setting is never served by a stale client.
        internal ResolverState GetResolverState(bool createDnsClient)
        {
            lock (_stateLock)
            {
                IDnsClient? dnsClient = _dnsClient;

                if (dnsClient is null && createDnsClient)
                {
                    if (_defaultDnsClient is null)
                    {
                        DnsClient created = new DnsClient(GetIPv6Mode(_networkType));
                        created.Cache = new DnsCache();
                        created.Proxy = _proxy;
                        created.DnssecValidation = true;

                        _defaultDnsClient = created;
                    }

                    dnsClient = _defaultDnsClient;
                }

                return new ResolverState(_networkType, _enableDANE, dnsClient);
            }
        }

        internal async ValueTask<DnsResolutionResult> ResolveAddressesAsync(string host, int port, CancellationToken cancellationToken)
        {
            // One consistent view of the settings for the whole resolution, so a concurrent setter cannot mix old and new values.
            ResolverState state = GetResolverState(false);
            HttpClientNetworkType networkType = state.NetworkType;
            bool enableDane = state.EnableDane;

            if (IPAddress.TryParse(host, out IPAddress? ip))
            {
                switch (networkType)
                {
                    case HttpClientNetworkType.IPv4Only:
                        if (ip.AddressFamily != AddressFamily.InterNetwork)
                            throw new HttpRequestException("HttpClientNetworkHandler current network type allows only IPv4 access.");

                        break;

                    case HttpClientNetworkType.IPv6Only:
                        if (ip.AddressFamily != AddressFamily.InterNetworkV6)
                            throw new HttpRequestException("HttpClientNetworkHandler current network type allows only IPv6 access.");

                        break;
                }

                return new DnsResolutionResult([ip], null, null);
            }

            state = GetResolverState(true);
            networkType = state.NetworkType;
            enableDane = state.EnableDane;
            IDnsClient dnsClient = state.DnsClient!;

            DnsDatagram response;
            IReadOnlyList<IPAddress> addresses;

            try
            {
                switch (networkType)
                {
                    case HttpClientNetworkType.IPv4Only:
                        {
                            response = await dnsClient.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN), cancellationToken);

                            addresses = Dns.DnsClient.ParseResponseA(response);
                            if (addresses.Count < 1)
                                throw new HttpRequestException("HttpClientNetworkHandler could not resolve IPv4 address for host: " + host);
                        }
                        break;

                    case HttpClientNetworkType.IPv6Only:
                        {
                            response = await dnsClient.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.AAAA, DnsClass.IN), cancellationToken);

                            addresses = Dns.DnsClient.ParseResponseAAAA(response);
                            if (addresses.Count < 1)
                                throw new HttpRequestException("HttpClientNetworkHandler could not resolve IPv6 address for host: " + host);
                        }
                        break;

                    default:
                        {
                            bool queryIpv6 = (networkType == HttpClientNetworkType.PreferIPv6) || IsPublicIPv6Available();
                            Task<DnsDatagram> ipv6Task = null;
                            Task<DnsDatagram> ipv4Task = null;
                            DnsDatagram ipv4Response = null;
                            DnsDatagram ipv6Response = null;
                            Exception ipv4Error = null;
                            Exception ipv6Error = null;

                            if (queryIpv6)
                            {
                                try
                                {
                                    ipv6Task = dnsClient.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.AAAA, DnsClass.IN), cancellationToken);
                                }
                                catch (Exception ex)
                                {
                                    ipv6Error = ex;
                                }
                            }

                            try
                            {
                                ipv4Task = dnsClient.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN), cancellationToken);
                            }
                            catch (Exception ex)
                            {
                                ipv4Error = ex;
                            }

                            if (ipv4Task != null)
                            {
                                try
                                {
                                    ipv4Response = await ipv4Task;
                                }
                                catch (Exception ex)
                                {
                                    ipv4Error = ex;
                                }
                            }

                            if (ipv6Task != null)
                            {
                                try
                                {
                                    ipv6Response = await ipv6Task;
                                }
                                catch (Exception ex)
                                {
                                    ipv6Error = ex;
                                }
                            }

                            IReadOnlyList<IPAddress> ipv4Addresses = ReadAddresses(ipv4Response, true, ref ipv4Error);
                            IReadOnlyList<IPAddress> ipv6Addresses = ipv6Task is null ? null : ReadAddresses(ipv6Response, false, ref ipv6Error);

                            if (ipv6Addresses is null)
                            {
                                addresses = ipv4Addresses;
                                response = ipv4Response;
                            }
                            else if (ipv4Addresses.Count == 0)
                            {
                                addresses = ipv6Addresses;
                                response = ipv6Response ?? ipv4Response;
                            }
                            else if (ipv6Addresses.Count == 0)
                            {
                                addresses = ipv4Addresses;
                                response = ipv4Response ?? ipv6Response;
                            }
                            else if (networkType == HttpClientNetworkType.PreferIPv6)
                            {
                                addresses = [.. ipv6Addresses, .. ipv4Addresses];
                                response = ipv6Response ?? ipv4Response;
                            }
                            else
                            {
                                addresses = ipv6Addresses.Interleave(ipv4Addresses);
                                response = ipv4Response ?? ipv6Response;
                            }

                            if ((addresses == null) || (addresses.Count < 1))
                            {
                                Exception error = ipv4Error ?? ipv6Error;
                                if (error is DnsClientException dnsError)
                                    throw dnsError;

                                throw new HttpRequestException("HttpClientNetworkHandler could not resolve IP address for host: " + host, error);
                            }
                        }
                        break;
                }
            }
            catch (DnsClientException ex)
            {
                throw new HttpRequestException("HttpClientNetworkHandler could not resolve IP address for host: " + host, ex);
            }

            string? tlsaBaseDomain = null;
            IReadOnlyList<DnsTLSARecordData>? tlsaRecords = null;

            if (enableDane)
            {
                try
                {
                    EnsureDaneUsesDnssecValidatingClient(dnsClient);

                    // baseDomain is the TLSA owner name after the secure CNAME chain. It is not the SNI name.
                    // An insecure CNAME stops the chain, so TLSA is queried only at the final trusted name.
                    string baseDomain = Dns.DnsClient.FollowTlsaOwnerName(response.Answer, host);

                    DnsDatagram tlsaResponse = await dnsClient.ResolveAsync(new DnsQuestionRecord("_" + port + "._tcp." + baseDomain, DnsResourceRecordType.TLSA, DnsClass.IN), cancellationToken);
                    IReadOnlyList<DnsTLSARecordData> tlsaRecords1 = Dns.DnsClient.ParseResponseTLSA(tlsaResponse);

                    if ((tlsaRecords1 is not null) && (tlsaRecords1.Count > 0))
                    {
                        tlsaBaseDomain = baseDomain;
                        tlsaRecords = tlsaRecords1!;
                    }
                    else if (Dns.DnsClient.HasNonSecureTlsaAnswer(tlsaResponse))
                    {
                        // TLSA was published but not Secure — fail closed rather than silently downgrade to PKIX.
                        throw new HttpRequestException("HttpClientNetworkHandler could not DNSSEC-validate DANE TLSA records for host: " + host);
                    }
                    else if (HasUnusableSecureTlsaRecords(tlsaResponse))
                    {
                        // A Secure TLSA RRset exists but none of its records is usable (RFC 6698 section 4.1 / RFC 7671 section 5.1): the host asked for DANE, so do not fall back to PKIX-only.
                        throw new HttpRequestException("HttpClientNetworkHandler found only unusable DANE TLSA records for host: " + host);
                    }
                }
                catch (HttpRequestException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    throw new HttpRequestException("HttpClientNetworkHandler could not resolve DANE TLSA record for host: " + host, ex);
                }
            }

            return new DnsResolutionResult([.. addresses], tlsaBaseDomain, tlsaRecords);
        }

        // Call only after ParseResponseTLSA produced no usable record: true when a Secure TLSA RR for the owner name was present but skipped as unusable.
        internal static bool HasUnusableSecureTlsaRecords(DnsDatagram tlsaResponse)
        {
            if ((tlsaResponse is null) || (tlsaResponse.RCODE != Dns.DnsResponseCode.NoError) || (tlsaResponse.Answer is null) || (tlsaResponse.Answer.Count == 0) || (tlsaResponse.Question.Count == 0))
                return false;

            string owner = Dns.DnsClient.FollowTlsaOwnerName(tlsaResponse.Answer, tlsaResponse.Question[0].Name);

            foreach (DnsResourceRecord record in tlsaResponse.Answer)
            {
                if ((record.Type == DnsResourceRecordType.TLSA) && (record.DnssecStatus == DnssecStatus.Secure) && DnsDatagram.EqualsIgnoreCaseAscii(record.Name, owner))
                    return true;
            }

            return false;
        }

        // Caller-supplied DnsClient must validate DNSSEC or DANE would silently ignore TLSA answers.
        internal static void EnsureDaneUsesDnssecValidatingClient(IDnsClient? dnsClient)
        {
            if (dnsClient is DnsClient concrete)
            {
                if (!concrete.DnssecValidation)
                    throw new HttpRequestException("DANE requires a DNSSEC-validating DnsClient.");

                return;
            }

            // Custom IDnsClient implementations must still produce Secure TLSA; HasNonSecureTlsaAnswer covers that path.
        }

        static IReadOnlyList<IPAddress> ReadAddresses(DnsDatagram response, bool ipv4, ref Exception error)
        {
            if (response == null)
                return Array.Empty<IPAddress>();

            try
            {
                if (ipv4)
                    return Dns.DnsClient.ParseResponseA(response);

                return Dns.DnsClient.ParseResponseAAAA(response);
            }
            catch (Exception ex)
            {
                error ??= ex;
                return Array.Empty<IPAddress>();
            }
        }

        // A missing trust anchor on the leaf element is what the DANE-TA Cert/Full fallback exists to resolve; any other leaf status
        // (revoked, not valid for usage, not time valid, ...) means the certificate itself is bad and the fallback must not run.
        internal static bool LeafHasIssueOtherThanMissingTrustAnchor(X509ChainStatus[] leafStatus)
        {
            foreach (X509ChainStatus status in leafStatus)
            {
                switch (status.Status)
                {
                    case X509ChainStatusFlags.NoError:
                    case X509ChainStatusFlags.PartialChain:
                    case X509ChainStatusFlags.UntrustedRoot:
                        continue;

                    default:
                        return true;
                }
            }

            return false;
        }

        internal static void ValidateDane(X509Certificate2 certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors, IReadOnlyList<DnsTLSARecordData> tlsaRecords)
        {
            if (sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
                throw new AuthenticationException("The remote certificate is invalid according to the validation procedure: " + sslPolicyErrors.ToString());

            foreach (DnsTLSARecordData tlsa in tlsaRecords)
            {
                switch (tlsa.CertificateUsage)
                {
                    case DnsTLSACertificateUsage.PKIX_TA:
                        {
                            if (sslPolicyErrors == SslPolicyErrors.None)
                            {
                                //PKIX is validating; validate TLSA
                                for (int i = 1; i < chain.ChainElements.Count; i++)
                                {
                                    X509ChainElement chainElement = chain.ChainElements[i];
                                    byte[] certificateAssociatedData = DnsTLSARecordData.GetCertificateAssociatedData(tlsa.Selector, tlsa.MatchingType, chainElement.Certificate);

                                    if (certificateAssociatedData.SequenceEqual(tlsa.CertificateAssociationData))
                                        return; //TLSA is validating
                                }
                            }
                        }
                        break;

                    case DnsTLSACertificateUsage.PKIX_EE:
                        {
                            if (sslPolicyErrors == SslPolicyErrors.None)
                            {
                                //PKIX is validating; validate TLSA
                                byte[] certificateAssociatedData = DnsTLSARecordData.GetCertificateAssociatedData(tlsa.Selector, tlsa.MatchingType, certificate);

                                if (certificateAssociatedData.SequenceEqual(tlsa.CertificateAssociationData))
                                    return; //TLSA is validating
                            }
                        }
                        break;

                    case DnsTLSACertificateUsage.DANE_TA:
                        {
                            bool pkixFailed = false;
                            bool leafHasBlockingIssue = false;

                            for (int i = 0; i < chain.ChainElements.Count; i++)
                            {
                                X509ChainElement chainElement = chain.ChainElements[i];

                                if (i == 0)
                                {
                                    //validate PKIX
                                    leafHasBlockingIssue = LeafHasIssueOtherThanMissingTrustAnchor(chainElement.ChainElementStatus);

                                    if (sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) || (chainElement.ChainElementStatus.Length > 0))
                                    {
                                        //cert has validation issues
                                        pkixFailed = true;
                                        break;
                                    }

                                    //first i.e. end entity certificate only requires cert validation
                                    continue;
                                }

                                //validate TLSA
                                byte[] certificateAssociatedData = DnsTLSARecordData.GetCertificateAssociatedData(tlsa.Selector, tlsa.MatchingType, chainElement.Certificate);
                                bool tlsaVerified = certificateAssociatedData.SequenceEqual(tlsa.CertificateAssociationData);

                                //validate PKIX
                                foreach (X509ChainStatus chainStatus in chainElement.ChainElementStatus)
                                {
                                    switch (chainStatus.Status)
                                    {
                                        case X509ChainStatusFlags.PartialChain:
                                        case X509ChainStatusFlags.UntrustedRoot:
                                            if (tlsaVerified)
                                                continue; //ignored issues since cert is TA

                                            //cert has validation issues
                                            break;
                                    }

                                    //cert has validation issues
                                    pkixFailed = true;
                                    break;
                                }

                                if (pkixFailed)
                                    break; //cert has validation issues; DANE-TA failed to validate

                                if (tlsaVerified)
                                    return; //TLSA is validating; DANE-TA was validated successfully
                            }

                            //DANE-TA(2) Cert(0) Full(0) is the only case where the server need not provide the TA
                            //cert in its chain (rfc7671). UntrustedRoot/PartialChain above still leave this path open
                            //unless the leaf failed a hostname check or has an issue (revoked, expired, not valid for usage) that the
                            //TA-only chain built below would not detect.
                            if ((tlsa.Selector == DnsTLSASelector.Cert) && (tlsa.MatchingType == DnsTLSAMatchingType.Full)
                                && !sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)
                                && !leafHasBlockingIssue)
                            {
                                X509Certificate2 taCert = X509CertificateLoader.LoadCertificate(tlsa.CertificateAssociationData);

                                using (X509Chain taChain = new X509Chain())
                                {
                                    taChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                                    taChain.ChainPolicy.CustomTrustStore.Add(taCert);
                                    taChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

                                    if (taChain.Build(certificate))
                                        return; //TA cert chain is validating
                                }
                            }

                            if (pkixFailed)
                                break;
                        }
                        break;

                    case DnsTLSACertificateUsage.DANE_EE:
                        {
                            if (sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                                break;

                            //validate PKIX
                            bool pkixFailed = false;

                            foreach (X509ChainStatus chainStatus in chain.ChainElements[0].ChainElementStatus)
                            {
                                switch (chainStatus.Status)
                                {
                                    case X509ChainStatusFlags.PartialChain:
                                    case X509ChainStatusFlags.UntrustedRoot:
                                    case X509ChainStatusFlags.HasExcludedNameConstraint:
                                    case X509ChainStatusFlags.HasNotDefinedNameConstraint:
                                    case X509ChainStatusFlags.HasNotPermittedNameConstraint:
                                    case X509ChainStatusFlags.HasNotSupportedNameConstraint:
                                    case X509ChainStatusFlags.InvalidNameConstraints:
                                    case X509ChainStatusFlags.NotTimeValid:
                                        //ignored issues
                                        continue;
                                }

                                //cert has validation issues
                                pkixFailed = true;
                                break;
                            }

                            if (pkixFailed)
                                break; //cert has validation issues

                            //PKIX is validating; validate TLSA
                            byte[] certificateAssociatedData = DnsTLSARecordData.GetCertificateAssociatedData(tlsa.Selector, tlsa.MatchingType, certificate);

                            if (certificateAssociatedData.SequenceEqual(tlsa.CertificateAssociationData))
                                return; //TLSA is validating
                        }
                        break;
                }
            }

            throw new AuthenticationException($"The SSL connection could not be established since the TLS certificate failed DANE validation: no matching TLSA record was found, or the certificate had one or more issues [{sslPolicyErrors}].");
        }

        private static bool IsPublicIPv6Available()
        {
            if (!Socket.OSSupportsIPv6)
                return false;

            if (DateTime.UtcNow > _publicIpv6AvailableLastCheckedOn.AddMilliseconds(PUBLIC_IPv6_CHECK_FREQUENCY))
            {
                _publicIpv6Available = NetUtilities.GetDefaultIPv6NetworkInfo(true) is not null;
                _publicIpv6AvailableLastCheckedOn = DateTime.UtcNow;
            }

            return _publicIpv6Available;
        }

        #endregion

        #region protected

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (_innerHandler.ConnectCallback != ConnectCallback)
                throw new NotSupportedException("ConnectCallback is not supported for SocketsHttpHandler.");

            if (request.Version == HttpVersion.Version30)
                request.Version = HttpVersion.Version20; //downgrade since http/3 is currently not supported

            return base.Send(request, cancellationToken);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (_innerHandler.ConnectCallback != ConnectCallback)
                throw new NotSupportedException("ConnectCallback is not supported for SocketsHttpHandler.");

            if (request.Version == HttpVersion.Version30)
                request.Version = HttpVersion.Version20; //downgrade since http/3 is currently not supported

            return await base.SendAsync(request, cancellationToken);
        }

        #endregion

        #region properties

        public new SocketsHttpHandler InnerHandler
        { get { return _innerHandler; } }

        public HttpClientNetworkType NetworkType
        {
            get { lock (_stateLock) { return _networkType; } }
            set
            {
                lock (_stateLock)
                {
                    _networkType = value;
                    _defaultDnsClient = null; //rebuilt on the next lookup with the new network type
                }
            }
        }

        public IDnsClient? DnsClient
        {
            get { lock (_stateLock) { return _dnsClient ?? _defaultDnsClient; } }
            set
            {
                lock (_stateLock)
                {
                    _dnsClient = value;
                    _defaultDnsClient = null;
                }
            }
        }

        public NetProxy? Proxy
        {
            get { lock (_stateLock) { return _proxy; } }
            set
            {
                lock (_stateLock)
                {
                    _proxy = value;
                    _defaultDnsClient = null; //rebuilt on the next lookup so DNS queries use the new proxy
                }
            }
        }

        public bool EnableDANE
        {
            get { lock (_stateLock) { return _enableDANE; } }
            set { lock (_stateLock) { _enableDANE = value; } }
        }

        /// <summary>
        /// When <c>false</c> (default) connections to private, loopback, link-local (including the 169.254.169.254 cloud metadata address), CGNAT,
        /// multicast and reserved addresses are refused, for URL literals, DNS results and redirect targets alike. Set to <c>true</c> only when the
        /// caller trusts every URL it requests and needs to reach internal hosts.
        /// </summary>
        public bool AllowPrivateDestinations
        {
            get { lock (_stateLock) { return _allowPrivateDestinations; } }
            set { lock (_stateLock) { _allowPrivateDestinations = value; } }
        }

        #endregion

        internal class DnsResolutionResult
        {
            #region variables

            readonly IPAddress[] _addresses;
            readonly string? _tlsaBaseDomain;
            readonly IReadOnlyList<DnsTLSARecordData>? _tlsaRecords;

            #endregion

            #region constructor

            public DnsResolutionResult(IPAddress[] addresses, string? tlsaBaseDomain, IReadOnlyList<DnsTLSARecordData>? tlsaRecords)
            {
                _addresses = addresses;
                _tlsaBaseDomain = tlsaBaseDomain;
                _tlsaRecords = tlsaRecords;
            }

            #endregion

            #region properties

            public IPAddress[] Addresses
            { get { return _addresses; } }

            public string? TlsaBaseDomain
            { get { return _tlsaBaseDomain; } }

            public IReadOnlyList<DnsTLSARecordData>? TlsaRecords
            { get { return _tlsaRecords; } }

            #endregion
        }
    }
}
