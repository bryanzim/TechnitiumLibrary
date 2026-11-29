using System;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Http.Client;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DaneEeNameMismatchTests
    {
        [Fact]
        public void DaneEeRejectsACertificateForADifferentName()
        {
            using (X509Certificate2 certificate = CreateCertificate("evil.example"))
            using (X509Chain chain = new X509Chain())
            {
                chain.Build(certificate);
                byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, certificate);
                DnsTLSARecordData tlsa = new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);

                Assert.Throws<AuthenticationException>(() => HttpClientNetworkHandler.ValidateDane(certificate, chain, SslPolicyErrors.RemoteCertificateNameMismatch, [tlsa]));
            }
        }

        static X509Certificate2 CreateCertificate(string dnsName)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(dnsName);
                request.CertificateExtensions.Add(san.Build());
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            }
        }
    }
}
