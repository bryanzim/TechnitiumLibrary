using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpProxyCertificateScopeTests
    {
        static X509Certificate2 CreateDnsCertificate(string dnsName)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(dnsName);
                request.CertificateExtensions.Add(san.Build());

                using (X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2)))
                {
                    return X509CertificateLoader.LoadCertificate(created.Export(X509ContentType.Cert));
                }
            }
        }

        [Fact]
        public void TheInstanceDefaultIsUnsetSoTheProcessWideValueApplies()
        {
            using (SmtpClientEx client = new SmtpClientEx())
                Assert.Null(client.IgnoreProxyCertificateErrors);
        }

        [Fact]
        public void TheInstanceSettingOverridesTheProcessWideValueInBothDirections()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                //process default off, instance on: this client accepts chain errors, others do not
                Assert.True(SmtpClientEx.AcceptProxyTunnelChainErrors(true, true, false, SslPolicyErrors.RemoteCertificateChainErrors, certificate, "mail.example.com"));
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, null, false, SslPolicyErrors.RemoteCertificateChainErrors, certificate, "mail.example.com"));

                //process default on, instance off: this client opts out
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, false, true, SslPolicyErrors.RemoteCertificateChainErrors, certificate, "mail.example.com"));
                Assert.True(SmtpClientEx.AcceptProxyTunnelChainErrors(true, null, true, SslPolicyErrors.RemoteCertificateChainErrors, certificate, "mail.example.com"));
            }
        }

        [Fact]
        public void TheSettingNeverAcceptsAWrongHostOrANonTunnelConnection()
        {
            using (X509Certificate2 wrongHost = CreateDnsCertificate("evil.example"))
            using (X509Certificate2 rightHost = CreateDnsCertificate("mail.example.com"))
            {
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, true, true, SslPolicyErrors.RemoteCertificateChainErrors, wrongHost, "mail.example.com"));
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(false, true, true, SslPolicyErrors.RemoteCertificateChainErrors, rightHost, "mail.example.com"));
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, true, true, SslPolicyErrors.RemoteCertificateNotAvailable | SslPolicyErrors.RemoteCertificateChainErrors, null, "mail.example.com"));
            }
        }

        [Fact]
        public void NoErrorsAndNameMismatchAreNotHandledByTheOverride()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, true, true, SslPolicyErrors.None, certificate, "mail.example.com"));
                Assert.False(SmtpClientEx.AcceptProxyTunnelChainErrors(true, true, true, SslPolicyErrors.RemoteCertificateNameMismatch, certificate, "mail.example.com"));
            }
        }

        [Fact]
        public void TheStaticDefaultStillRoundTrips()
        {
            bool original = SmtpClientEx.IgnoreCertificateErrorsForProxy;
            try
            {
                SmtpClientEx.IgnoreCertificateErrorsForProxy = true;
                Assert.True(SmtpClientEx.IgnoreCertificateErrorsForProxy);
            }
            finally
            {
                SmtpClientEx.IgnoreCertificateErrorsForProxy = original;
            }
        }
    }
}
