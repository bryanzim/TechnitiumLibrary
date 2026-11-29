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
    public sealed class DaneTaFallbackTests
    {
        [Fact]
        public void DaneTaFullFallbackRunsWhenThePresentedChainIsUntrusted()
        {
            using (X509Certificate2 ta = CreateSelfSignedCa("ta.example"))
            using (X509Certificate2 leaf = CreateLeaf("www.example", ta))
            {
                using (X509Chain untrusted = new X509Chain())
                {
                    untrusted.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    // Include the TA in ExtraStore so the presented path reaches the trust anchor
                    // but remains UntrustedRoot without a system trust for that CA.
                    untrusted.ChainPolicy.ExtraStore.Add(ta);
                    Assert.False(untrusted.Build(leaf));

                    byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, ta);
                    DnsTLSARecordData tlsa = new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_TA, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);

                    HttpClientNetworkHandler.ValidateDane(leaf, untrusted, SslPolicyErrors.RemoteCertificateChainErrors, [tlsa]);
                }
            }
        }

        [Fact]
        public void DaneTaFullFallbackRunsWhenTheTrustAnchorIsOmittedFromTheChain()
        {
            using (X509Certificate2 ta = CreateSelfSignedCa("ta.example"))
            using (X509Certificate2 leaf = CreateLeaf("www.example", ta))
            {
                using (X509Chain partial = new X509Chain())
                {
                    partial.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    Assert.False(partial.Build(leaf));

                    byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, ta);
                    DnsTLSARecordData tlsa = new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_TA, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);

                    HttpClientNetworkHandler.ValidateDane(leaf, partial, SslPolicyErrors.RemoteCertificateChainErrors, [tlsa]);
                }
            }
        }

        [Fact]
        public void DaneTaFullFallbackStillRejectsAHostnameMismatch()
        {
            using (X509Certificate2 ta = CreateSelfSignedCa("ta.example"))
            using (X509Certificate2 leaf = CreateLeaf("evil.example", ta))
            {
                using (X509Chain untrusted = new X509Chain())
                {
                    untrusted.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    untrusted.ChainPolicy.ExtraStore.Add(ta);
                    untrusted.Build(leaf);

                    byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, ta);
                    DnsTLSARecordData tlsa = new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_TA, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);

                    Assert.Throws<AuthenticationException>(() => HttpClientNetworkHandler.ValidateDane(leaf, untrusted, SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors, [tlsa]));
                }
            }
        }

        static X509Certificate2 CreateSelfSignedCa(string dnsName)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(dnsName);
                request.CertificateExtensions.Add(san.Build());
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60));
            }
        }

        static X509Certificate2 CreateLeaf(string dnsName, X509Certificate2 issuer)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + dnsName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(dnsName);
                request.CertificateExtensions.Add(san.Build());
                byte[] serial = Guid.NewGuid().ToByteArray();
                serial[0] &= 0x7f;
                return request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial).CopyWithPrivateKey(rsa);
            }
        }
    }
}
