using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpTunnelCertificateTests
    {
        [Fact]
        public void ADirectConnectionAcceptsOnlyACleanCertificate()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                Assert.True(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.None, false, "mail.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, false, "mail.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateChainErrors, false, "mail.example.com", certificate));
            }
        }

        [Fact]
        public void ATunnelAcceptsACertificateThatNamesTheSmtpHost()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                Assert.True(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "mail.example.com", certificate));
                Assert.True(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "Mail.Example.COM", certificate));
                Assert.True(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.None, true, "mail.example.com", certificate));
            }
        }

        [Fact]
        public void ATunnelRejectsACertificateForADifferentName()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("evil.example"))
            {
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "mail.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.None, true, "mail.example.com", certificate));
            }
        }

        [Fact]
        public void ATunnelRejectsACertificateThatOnlyNamesTheTunnelAddress()
        {
            using (X509Certificate2 certificate = CreateIpCertificate(IPAddress.Loopback))
            {
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.None, true, "mail.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "mail.example.com", certificate));
            }
        }

        [Fact]
        public void ATunnelRejectsNameMismatchWithoutATargetOrCertificate()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, null, certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "mail.example.com", null));
            }
        }

        [Fact]
        public void OtherCertificateErrorsAreNotAcceptedJustBecauseTheConnectionIsATunnel()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("mail.example.com"))
            {
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateChainErrors, true, "mail.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNotAvailable, true, "mail.example.com", null));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors, true, "mail.example.com", certificate));
            }
        }

        [Fact]
        public void AWildcardCertificateMatchesOneLabelUnderTheSmtpHost()
        {
            using (X509Certificate2 certificate = CreateDnsCertificate("*.example.com"))
            {
                Assert.True(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "smtp.example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "example.com", certificate));
                Assert.False(SmtpClientEx.AcceptSmtpCertificate(SslPolicyErrors.RemoteCertificateNameMismatch, true, "a.b.example.com", certificate));
            }
        }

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

        static X509Certificate2 CreateIpCertificate(IPAddress address)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + address.ToString(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddIpAddress(address);
                request.CertificateExtensions.Add(san.Build());

                using (X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2)))
                {
                    return X509CertificateLoader.LoadCertificate(created.Export(X509ContentType.Cert));
                }
            }
        }
    }
}
