/*
Technitium Library
Copyright (C) 2022  Shreyas Zare (shreyas@technitium.com)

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
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Security.Cryptography
{
    public sealed class RevocationCertificate
    {
        #region variables

        static readonly DateTime _epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        internal const int MaxResponseLength = 64 * 1024;
        internal const int ResponseBodyTimeoutMilliseconds = 30000;

        byte _formatVersion;
        string _serialNumber;
        DateTime _revokedOnUTC;
        byte[] _signature;
        string _hashAlgo;

        #endregion

        #region constructor

        public RevocationCertificate(Certificate certToRevoke, string hashAlgo, AsymmetricCryptoKey privateKey)
        {
            _formatVersion = 2;
            _serialNumber = certToRevoke.SerialNumber;
            _revokedOnUTC = _epoch.AddSeconds(ToUnixSeconds(DateTime.UtcNow));
            _hashAlgo = hashAlgo;
            _signature = privateKey.Sign(GetHash(_formatVersion, hashAlgo, _serialNumber, _revokedOnUTC), hashAlgo);
        }

        public RevocationCertificate(Stream s)
        {
            ReadFrom(s);
        }

        #endregion

        #region static

        public static void WriteNotFoundServerResponseTo(Stream s)
        {
            if (s == null)
                throw new ArgumentNullException(nameof(s));

            // An unsigned 0 byte is not an authenticated "not revoked" status. Servers must not emit it;
            // use RevocationGoodResponse.WriteServerResponseTo to answer "not revoked" with a signed, timestamped assertion.
            throw new NotSupportedException("Unsigned revocation not-found responses are not supported. Use RevocationGoodResponse instead.");
        }

        public static bool IsRevoked(Certificate certToCheck, out RevocationCertificate revokeCert, NetProxy proxy = null, int timeout = 10000, bool softFail = false)
        {
            if (certToCheck.RevocationURL == null)
                throw new CryptoException("Certificate does not support revocation.");

            using (HttpMessageHandler handler = CreateSecureMessageHandler(proxy))
            {
                return IsRevoked(certToCheck, handler, out revokeCert, timeout, softFail);
            }
        }

        // Without a proxy the SocketsHttpHandler.ConnectCallback resolves and filters the destination itself. With a proxy
        // the callback only sees the proxy hop and the destination is resolved by the proxy, so the destination is also resolved
        // locally (for filtering only) and every address must be allowed before the request is sent. The proxy may still resolve
        // differently (DNS rebinding); the local check is a best-effort fail-closed filter, preferred over no filtering at all.
        internal static HttpMessageHandler CreateSecureMessageHandler(NetProxy proxy = null, Func<string, CancellationToken, Task<IPAddress[]>> resolver = null)
        {
            SocketsHttpHandler inner = CreateSecureHandler(proxy);

            if (proxy == null)
                return inner;

            return new DestinationFilterHandler(inner, resolver);
        }

        internal static async Task EnsureDestinationAllowedAsync(Uri destination, Func<string, CancellationToken, Task<IPAddress[]>> resolver, CancellationToken cancellationToken)
        {
            if (destination is null)
                throw new CryptoException("Revocation URL host is not allowed.");

            string host = destination.DnsSafeHost;

            if (!IsAllowedRevocationHost(host))
                throw new CryptoException("Revocation URL host is not allowed.");

            if (IPAddress.TryParse(host, out IPAddress literal))
            {
                if (!IsAllowedRevocationAddress(literal))
                    throw new CryptoException("Revocation URL host is not allowed.");

                return;
            }

            IPAddress[] addresses;

            try
            {
                addresses = await (resolver ?? DefaultResolveAsync)(host, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new CryptoException("Revocation URL host could not be resolved.", ex);
            }

            if ((addresses == null) || (addresses.Length == 0))
                throw new CryptoException("Revocation URL host could not be resolved.");

            foreach (IPAddress address in addresses)
            {
                if (!IsAllowedRevocationAddress(address))
                    throw new CryptoException("Revocation URL host is not allowed.");
            }
        }

        static Task<IPAddress[]> DefaultResolveAsync(string host, CancellationToken cancellationToken)
        {
            return System.Net.Dns.GetHostAddressesAsync(host, cancellationToken);
        }

        sealed class DestinationFilterHandler : DelegatingHandler
        {
            readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolver;

            public DestinationFilterHandler(HttpMessageHandler inner, Func<string, CancellationToken, Task<IPAddress[]>> resolver)
                : base(inner)
            {
                _resolver = resolver;
            }

            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                EnsureDestinationAllowedAsync(request.RequestUri, _resolver, cancellationToken).GetAwaiter().GetResult();
                return base.Send(request, cancellationToken);
            }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                await EnsureDestinationAllowedAsync(request.RequestUri, _resolver, cancellationToken).ConfigureAwait(false);
                return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
        }

        internal static SocketsHttpHandler CreateSecureHandler(NetProxy proxy = null)
        {
            SocketsHttpHandler handler = new SocketsHttpHandler();
            handler.AllowAutoRedirect = false;
            handler.UseProxy = proxy != null;
            if (proxy != null)
                handler.Proxy = proxy;

            // When UseProxy is true, ConnectCallback is invoked for the local HTTP relay (loopback),
            // not the revocation destination. Allow that hop; destination filtering stays on the URL host.
            IPEndPoint allowedProxyEndPoint = null;
            if (proxy != null)
            {
                Uri proxyUri = proxy.GetProxy(new Uri("https://revocation.invalid/"));
                if (IPEndPoint.TryParse(proxyUri.IsDefaultPort ? proxyUri.Host + ":" + proxyUri.Port : proxyUri.Authority, out IPEndPoint parsed)
                    || (IPAddress.TryParse(proxyUri.Host, out IPAddress proxyAddress) && IPEndPoint.TryParse(proxyAddress + ":" + proxyUri.Port, out parsed)))
                {
                    allowedProxyEndPoint = parsed;
                }
                else if (IPAddress.TryParse(proxyUri.DnsSafeHost, out proxyAddress))
                {
                    allowedProxyEndPoint = new IPEndPoint(proxyAddress, proxyUri.Port);
                }
            }

            handler.ConnectCallback = async (context, cancellationToken) =>
            {
                EndPoint endPoint = context.DnsEndPoint;

                if (endPoint is DnsEndPoint dns)
                {
                    if ((allowedProxyEndPoint != null) && IsSameEndPoint(dns, allowedProxyEndPoint))
                        return await ConnectSocketAsync(allowedProxyEndPoint.Address, allowedProxyEndPoint.Port, cancellationToken).ConfigureAwait(false);

                    if (!IsAllowedRevocationHost(dns.Host))
                        throw new CryptoException("Revocation URL host is not allowed.");

                    IPAddress[] addresses;
                    if (IPAddress.TryParse(dns.Host, out IPAddress literal))
                    {
                        if (!IsAllowedRevocationAddress(literal))
                            throw new CryptoException("Revocation URL host is not allowed.");

                        addresses = new[] { literal };
                    }
                    else
                    {
                        addresses = await System.Net.Dns.GetHostAddressesAsync(dns.Host, cancellationToken).ConfigureAwait(false);
                    }

                    foreach (IPAddress address in addresses)
                    {
                        if (!IsAllowedRevocationAddress(address))
                            continue;

                        try
                        {
                            return await ConnectSocketAsync(address, dns.Port, cancellationToken).ConfigureAwait(false);
                        }
                        catch
                        { }
                    }

                    throw new CryptoException("Revocation URL host is not allowed.");
                }

                if (endPoint is IPEndPoint ipEndPoint)
                {
                    if ((allowedProxyEndPoint != null) && IsSameEndPoint(ipEndPoint, allowedProxyEndPoint))
                        return await ConnectSocketAsync(ipEndPoint.Address, ipEndPoint.Port, cancellationToken).ConfigureAwait(false);

                    if (!IsAllowedRevocationAddress(ipEndPoint.Address))
                        throw new CryptoException("Revocation URL host is not allowed.");

                    return await ConnectSocketAsync(ipEndPoint.Address, ipEndPoint.Port, cancellationToken).ConfigureAwait(false);
                }

                throw new CryptoException("Revocation URL host is not allowed.");
            };

            return handler;
        }

        static async Task<NetworkStream> ConnectSocketAsync(IPAddress address, int port, CancellationToken cancellationToken)
        {
            Socket socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        internal static bool IsSameEndPoint(DnsEndPoint dns, IPEndPoint proxyEndPoint)
        {
            if ((dns is null) || (proxyEndPoint is null) || (dns.Port != proxyEndPoint.Port))
                return false;

            if (!IPAddress.TryParse(dns.Host, out IPAddress address))
                return dns.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) && IPAddress.IsLoopback(proxyEndPoint.Address);

            return IsSameEndPoint(new IPEndPoint(address, dns.Port), proxyEndPoint);
        }

        internal static bool IsSameEndPoint(IPEndPoint a, IPEndPoint b)
        {
            if ((a is null) || (b is null) || (a.Port != b.Port))
                return false;

            IPAddress left = a.Address.IsIPv4MappedToIPv6 ? a.Address.MapToIPv4() : a.Address;
            IPAddress right = b.Address.IsIPv4MappedToIPv6 ? b.Address.MapToIPv4() : b.Address;
            return left.Equals(right);
        }

        // softFail = false (default, fail closed): any fetch failure, non-success HTTP status, empty/truncated/unsigned body,
        // bad signature, or stale not-revoked answer throws. The only way to learn "not revoked" is an issuer-signed, fresh
        // RevocationGoodResponse (status 2) - or no revocation URL at all, which the caller handles.
        //
        // softFail = true weakens this: a transport failure or non-success HTTP status (404, 5xx, ...) is treated as "not
        // revoked" WITHOUT authentication, so anyone who can block or tamper with the request can hide a revocation.
        // It never covers a response that was received and fails parsing, signature, serial, or freshness checks.
        internal static bool IsRevoked(Certificate certToCheck, HttpMessageHandler handler, out RevocationCertificate revokeCert, int timeout = 10000, bool softFail = false, TimeSpan? maxGoodResponseAge = null)
        {
            if (certToCheck.RevocationURL == null)
                throw new CryptoException("Certificate does not support revocation.");

            if (handler == null)
                throw new ArgumentNullException(nameof(handler));

            Uri requestUri = BuildRevocationRequestUri(certToCheck.RevocationURL, certToCheck.SerialNumber);
            revokeCert = null;

            MemoryStream copy = new MemoryStream();
            try
            {
                using (HttpClient client = CreateHttpClient(handler))
                {
                    if (timeout > 0)
                        client.Timeout = TimeSpan.FromMilliseconds(timeout);

                    using (HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, requestUri))
                    using (HttpResponseMessage response = client.Send(request, HttpCompletionOption.ResponseHeadersRead))
                    {
                        if (!response.IsSuccessStatusCode)
                        {
                            if (softFail)
                                return false;

                            response.EnsureSuccessStatusCode();
                        }

                        using (Stream s = response.Content.ReadAsStream())
                            CopyResponseBody(s, copy, MaxResponseLength);
                    }
                }
            }
            catch (InvalidCertificateException)
            {
                copy.Dispose();
                throw;
            }
            catch (CryptoException)
            {
                copy.Dispose();
                throw;
            }
            catch (Exception) when (softFail)
            {
                // Soft-fail only covers transport/fetch failures — not parse or signature checks.
                copy.Dispose();
                revokeCert = null;
                return false;
            }

            try
            {
                copy.Position = 0;
                revokeCert = ParseRevocationStatus(copy, out RevocationGoodResponse goodResponse);

                if (goodResponse is not null)
                {
                    // An authenticated "not revoked" answer: it must be signed by the issuer, name this certificate,
                    // and be fresh so that an old answer cannot be replayed after the certificate is revoked.
                    if (!goodResponse.IsValid(certToCheck))
                        throw new InvalidCertificateException("Revocation not-revoked response signature is invalid.");

                    if (!goodResponse.IsFresh(DateTime.UtcNow, maxGoodResponseAge ?? RevocationGoodResponse.DefaultMaxAge))
                        throw new InvalidCertificateException("Revocation not-revoked response is not fresh.");

                    return false;
                }

                if (!revokeCert.IsValid(certToCheck))
                    throw new InvalidCertificateException("Revocation certificate signature is invalid.");

                return true;
            }
            finally
            {
                copy.Dispose();
            }
        }

        internal static HttpClient CreateHttpClient(HttpMessageHandler handler)
        {
            if (handler == null)
                throw new ArgumentNullException(nameof(handler));

            HttpClient client = new HttpClient(handler, disposeHandler: false);
            client.MaxResponseContentBufferSize = MaxResponseLength;
            return client;
        }

        internal static void CopyResponseBody(Stream source, Stream destination, int maxLength)
        {
            CopyResponseBody(source, destination, maxLength, ResponseBodyTimeoutMilliseconds);
        }

        internal static void CopyResponseBody(Stream source, Stream destination, int maxLength, int readTimeoutMilliseconds)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));

            if (destination == null)
                throw new ArgumentNullException(nameof(destination));

            if (maxLength < 1)
                throw new ArgumentOutOfRangeException(nameof(maxLength));

            ApplyReadTimeout(source, readTimeoutMilliseconds);

            // HttpClient response streams often report CanTimeout=false, so ReadTimeout is a no-op.
            // Enforce a deadline with ReadAsync + CancellationToken instead.
            using (CancellationTokenSource timeout = CreateBodyReadTimeout(readTimeoutMilliseconds))
            {
                byte[] buffer = new byte[8192];
                int total = 0;
                int read;

                try
                {
                    while ((read = source.ReadAsync(buffer.AsMemory(0, buffer.Length), timeout.Token).AsTask().GetAwaiter().GetResult()) > 0)
                    {
                        total += read;
                        if (total > maxLength)
                            throw new CryptoException("Revocation response exceeds the allowed maximum.");

                        destination.Write(buffer, 0, read);
                    }
                }
                catch (OperationCanceledException) when (timeout.IsCancellationRequested)
                {
                    throw new CryptoException("Revocation response body read timed out.");
                }
            }
        }

        internal static CancellationTokenSource CreateBodyReadTimeout(int readTimeoutMilliseconds)
        {
            if (readTimeoutMilliseconds < 1)
                return new CancellationTokenSource();

            return new CancellationTokenSource(readTimeoutMilliseconds);
        }

        internal static void ApplyReadTimeout(Stream stream, int readTimeoutMilliseconds)
        {
            if ((stream == null) || (readTimeoutMilliseconds < 1) || !stream.CanTimeout)
                return;

            try
            {
                stream.ReadTimeout = readTimeoutMilliseconds;
            }
            catch (InvalidOperationException)
            { }
        }

        internal static bool IsAllowedRevocationHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            host = host.Trim().TrimEnd('.');
            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
                return false;

            if (!IPAddress.TryParse(host, out IPAddress address))
                return true; // hostname; connect-time filter applies after resolve

            return IsAllowedRevocationAddress(address);
        }

        internal static bool IsAllowedRevocationAddress(IPAddress address)
        {
            if (address == null)
                return false;

            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            // IPv4-compatible ::a.b.c.d (deprecated) — unwrap embedded IPv4.
            if ((address.AddressFamily == AddressFamily.InterNetworkV6) && !address.IsIPv4MappedToIPv6)
            {
                byte[] bytes = address.GetAddressBytes();
                bool ipv4Compatible = true;
                for (int i = 0; i < 12; i++)
                {
                    if (bytes[i] != 0)
                    {
                        ipv4Compatible = false;
                        break;
                    }
                }

                if (ipv4Compatible && !((bytes[12] == 0) && (bytes[13] == 0) && (bytes[14] == 0) && (bytes[15] == 0))
                    && !((bytes[12] == 0) && (bytes[13] == 0) && (bytes[14] == 0) && (bytes[15] == 1)))
                {
                    address = new IPAddress(new ReadOnlySpan<byte>(bytes, 12, 4));
                }
            }

            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast))
                return false;

            if (NetUtilities.IsPrivateIP(address))
                return false;

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal || address.IsIPv6Multicast)
                    return false;
            }

            return true;
        }

        internal static Uri BuildRevocationRequestUri(Uri revocationUrl, string serialNumber)
        {
            if (revocationUrl == null)
                throw new ArgumentNullException(nameof(revocationUrl));

            if (serialNumber == null)
                throw new ArgumentNullException(nameof(serialNumber));

            if (!revocationUrl.IsAbsoluteUri
                || ((revocationUrl.Scheme != Uri.UriSchemeHttp) && (revocationUrl.Scheme != Uri.UriSchemeHttps)))
                throw new CryptoException("Revocation URL must use http or https.");

            if (!IsAllowedRevocationHost(revocationUrl.Host))
                throw new CryptoException("Revocation URL host is not allowed.");

            UriBuilder builder = new UriBuilder(revocationUrl);
            string serialParameter = "sn=" + Uri.EscapeDataString(serialNumber);
            string existingQuery = builder.Query;

            if (existingQuery.StartsWith("?", StringComparison.Ordinal))
                existingQuery = existingQuery.Substring(1);

            if (existingQuery.Length == 0)
                builder.Query = serialParameter;
            else
                builder.Query = existingQuery + "&" + serialParameter;

            return builder.Uri;
        }

        internal static RevocationCertificate ParseRevocationResponse(Stream responseStream)
        {
            RevocationCertificate revocation = ParseRevocationStatus(responseStream, out RevocationGoodResponse goodResponse);

            if (goodResponse is not null)
                throw new InvalidCertificateException("Response is a not-revoked assertion, not a revocation certificate.");

            return revocation;
        }

        // Returns the revocation certificate for status 1, or null with a signed not-revoked assertion for status 2.
        // Status 0 (unsigned "not found") is never accepted because it carries no authentication.
        internal static RevocationCertificate ParseRevocationStatus(Stream responseStream, out RevocationGoodResponse goodResponse)
        {
            if (responseStream == null)
                throw new ArgumentNullException(nameof(responseStream));

            goodResponse = null;

            switch (responseStream.ReadByte())
            {
                case -1:
                    throw new EndOfStreamException();

                case 0:
                    throw new InvalidCertificateException("Unsigned revocation status is not accepted.");

                case 1:
                    return new RevocationCertificate(responseStream);

                case RevocationGoodResponse.ResponseStatus:
                    goodResponse = new RevocationGoodResponse(responseStream);
                    return null;

                default:
                    throw new CryptoException("RevokedCertificate version not supported.");
            }
        }

        static ulong ToUnixSeconds(DateTime revokedOnUTC)
        {
            return Convert.ToUInt64((revokedOnUTC - _epoch).TotalSeconds);
        }

        private static bool IsValid(Certificate certToCheck, DateTime revokedOnUTC, byte[] signature, string hashAlgo, byte version)
        {
            Certificate signingCert = GetSigningCertificate(certToCheck);

            HashAlgorithms.EnsureAllowedForVerification(hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);

            return AsymmetricCryptoKey.Verify(GetHash(version, hashAlgo, certToCheck.SerialNumber, revokedOnUTC), signature, hashAlgo, signingCert);
        }

        internal static Certificate GetSigningCertificate(Certificate certToCheck)
        {
            if (certToCheck.IssuerSignature == null)
                throw new InvalidCertificateException("Certificate is not signed.");

            Certificate signingCert = certToCheck.IssuerSignature.SigningCertificate;
            if (signingCert != null)
                return signingCert;

            // A self-signed certificate has no embedded issuer. Its own key is the revocation signer.
            // Any other certificate with a missing issuer fails closed instead of dereferencing a null signer.
            if (certToCheck.IssuerSignature.VerifyIssuerSignature(certToCheck.GetHash(certToCheck.IssuerSignature.HashAlgorithm), certToCheck))
                return certToCheck;

            throw new InvalidCertificateException("Certificate is missing a signing certificate.");
        }

        private static byte[] GetHash(byte version, string hashAlgorithm, string serialNumber, DateTime revokedOnUTC)
        {
            using (MemoryStream mS = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(mS);

                //serial number
                byte[] serialBytes = Encoding.UTF8.GetBytes(serialNumber);
                bW.Write(Convert.ToByte(serialBytes.Length));
                bW.Write(serialBytes);

                //revoked on. Version 2 stores whole Unix seconds, so the signature has to cover that value.
                if (version == 1)
                    bW.Write(revokedOnUTC.ToBinary());
                else
                    bW.Write(ToUnixSeconds(revokedOnUTC));

                bW.Flush();
                mS.Position = 0;

                using (System.Security.Cryptography.HashAlgorithm hash = HashAlgorithms.Create(hashAlgorithm))
                    return hash.ComputeHash(mS);
            }
        }

        #endregion

        #region private

        private void ReadFrom(Stream s)
        {
            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "RC")
                throw new InvalidCertificateException("Invalid RevocationCertificate format.");

            switch (bR.ReadByte()) //version
            {
                case 1:
                    _formatVersion = 1;
                    _serialNumber = Encoding.UTF8.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    _revokedOnUTC = DateTime.FromBinary(bR.ReadInt64());
                    _signature = bR.ReadExactBytes(bR.ReadUInt16());
                    _hashAlgo = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    break;

                case 2:
                    _formatVersion = 2;
                    _serialNumber = Encoding.UTF8.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    _revokedOnUTC = _epoch.AddSeconds(bR.ReadUInt64());
                    _signature = bR.ReadExactBytes(bR.ReadUInt16());
                    _hashAlgo = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadByte()));
                    break;

                default:
                    throw new InvalidCertificateException("RevocationCertificate format version not supported.");
            }
        }

        #endregion

        #region public

        public bool IsValid(Certificate certToCheck)
        {
            if (certToCheck.SerialNumber != _serialNumber)
                throw new CryptoException("Certificate serial number does not match with the revocation certificate.");

            return IsValid(certToCheck, _revokedOnUTC, _signature, _hashAlgo, _formatVersion);
        }

        public void WriteFoundServerResponseTo(Stream s)
        {
            s.WriteByte((byte)1); //found
            WriteTo(s);
        }

        public void WriteTo(Stream s)
        {
            //format
            s.Write(Encoding.ASCII.GetBytes("RC"), 0, 2);

            // The signature covers this version's timestamp encoding, so a rewrite has to keep both.
            // Version 1 stores DateTime.ToBinary(). Version 2 stores whole Unix seconds.
            s.WriteByte(_formatVersion);

            //serial number
            byte[] serialBytes = Encoding.UTF8.GetBytes(_serialNumber);
            s.WriteByte(Convert.ToByte(serialBytes.Length));
            s.Write(serialBytes, 0, serialBytes.Length);

            //revoked on
            if (_formatVersion == 1)
                s.Write(BitConverter.GetBytes(_revokedOnUTC.ToBinary()), 0, 8);
            else
                s.Write(BitConverter.GetBytes(ToUnixSeconds(_revokedOnUTC)), 0, 8);

            //signature
            s.Write(BitConverter.GetBytes(Convert.ToUInt16(_signature.Length)), 0, 2);
            s.Write(_signature, 0, _signature.Length);

            //hash algo
            s.WriteByte(Convert.ToByte(_hashAlgo.Length));
            s.Write(Encoding.ASCII.GetBytes(_hashAlgo), 0, _hashAlgo.Length);
        }

        #endregion

        #region properties

        public string SerialNumber
        { get { return _serialNumber; } }

        public DateTime RevokedOnUTC
        { get { return _revokedOnUTC; } }

        public byte[] Signature
        { get { return _signature; } }

        public string HashAlgorithm
        { get { return _hashAlgo; } }

        #endregion
    }
}
