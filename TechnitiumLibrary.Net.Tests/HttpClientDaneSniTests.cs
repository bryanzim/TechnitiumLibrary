using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpClientDaneSniTests
    {
        [Fact]
        public async Task DaneSniStaysOnTheRequestedHostWhenTlsaFollowsACname()
        {
            const string requestedHost = "www.example.com";
            const string cnameTarget = "cdn.example.net";

            using (X509Certificate2 certificate = CreateCertificate(requestedHost))
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                TaskCompletionSource<string> sni = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                Task server = AcceptAndCaptureSniAsync(listener, certificate, sni);

                using (HttpClientNetworkHandler handler = new HttpClientNetworkHandler())
                {
                    handler.NetworkType = HttpClientNetworkType.IPv4Only;
                    handler.EnableDANE = true;
                    handler.DnsClient = new CnameTlsaDnsClient(requestedHost, cnameTarget, IPAddress.Loopback);

                    HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "https://" + requestedHost + ":" + port + "/");
                    request.Headers.Host = requestedHost + ":" + port;
                    ConstructorInfo contextConstructor = typeof(SocketsHttpConnectionContext).GetConstructor(BindingFlags.Instance | BindingFlags.NonPublic, null, new Type[] { typeof(DnsEndPoint), typeof(HttpRequestMessage), typeof(long) }, null);
                    SocketsHttpConnectionContext context = (SocketsHttpConnectionContext)contextConstructor.Invoke(new object[] { new DnsEndPoint(requestedHost, port), request, 0L });

                    MethodInfo connect = typeof(HttpClientNetworkHandler).GetMethod("ConnectCallback", BindingFlags.Instance | BindingFlags.NonPublic);
                    ValueTask<Stream> connectTask = (ValueTask<Stream>)connect.Invoke(handler, new object[] { context, CancellationToken.None });

                    try
                    {
                        Stream stream = await connectTask;
                        stream.Dispose();
                    }
                    catch (Exception)
                    {
                        // Certificate checks run after the ClientHello. The captured SNI is the assertion.
                    }
                }

                string captured = await sni.Task.WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(requestedHost, captured);

                listener.Stop();
                await server.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }

        static async Task AcceptAndCaptureSniAsync(TcpListener listener, X509Certificate2 certificate, TaskCompletionSource<string> sni)
        {
            using (TcpClient client = await listener.AcceptTcpClientAsync())
            using (NetworkStream stream = client.GetStream())
            using (SslStream ssl = new SslStream(stream))
            {
                SslServerAuthenticationOptions options = new SslServerAuthenticationOptions();
                options.ServerCertificateSelectionCallback = delegate (object sender, string hostName)
                {
                    sni.TrySetResult(hostName);
                    return certificate;
                };

                try
                {
                    await ssl.AuthenticateAsServerAsync(options);
                }
                catch (Exception)
                { }
            }
        }

        static X509Certificate2 CreateCertificate(string host)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + host, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(host);
                request.CertificateExtensions.Add(san.Build());

                using (X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2)))
                    return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
            }
        }

        sealed class CnameTlsaDnsClient : IDnsClient
        {
            readonly string _requestedHost;
            readonly string _cnameTarget;
            readonly IPAddress _address;

            public CnameTlsaDnsClient(string requestedHost, string cnameTarget, IPAddress address)
            {
                _requestedHost = requestedHost;
                _cnameTarget = cnameTarget;
                _address = address;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                if (question.Type == DnsResourceRecordType.A)
                {
                    DnsResourceRecord cname = new DnsResourceRecord(_requestedHost, DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData(_cnameTarget));
                    cname.SetDnssecStatus(DnssecStatus.Secure, true);

                    DnsResourceRecord address = new DnsResourceRecord(_cnameTarget, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(_address));
                    address.SetDnssecStatus(DnssecStatus.Secure, true);

                    return Task.FromResult(Response(question, cname, address));
                }

                if ((question.Type == DnsResourceRecordType.TLSA) && question.Name.Contains(_cnameTarget, StringComparison.OrdinalIgnoreCase))
                {
                    byte[] association = new byte[] { 1, 2, 3, 4 };
                    DnsResourceRecord tlsa = new DnsResourceRecord(question.Name, DnsResourceRecordType.TLSA, DnsClass.IN, 300, new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association));
                    tlsa.SetDnssecStatus(DnssecStatus.Secure, true);
                    return Task.FromResult(Response(question, tlsa));
                }

                return Task.FromResult(Response(question));
            }

            static DnsDatagram Response(DnsQuestionRecord question, params DnsResourceRecord[] answers)
            {
                return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, answers);
            }
        }
    }
}
