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
        public void DaneEeRejectsAMatchingCertificateWhenTheNameDoesNotMatch()
        {
            using (X509Certificate2 certificate = CreateCertificate("www.example.com", false))
            using (X509Chain chain = new X509Chain())
            {
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.Build(certificate);

                DnsTLSARecordData tlsa = DaneEndEntity(certificate);

                HttpClientNetworkHandler.ValidateDane(certificate, chain, SslPolicyErrors.None, [tlsa]);
                Assert.Throws<AuthenticationException>(() => HttpClientNetworkHandler.ValidateDane(certificate, chain, SslPolicyErrors.RemoteCertificateNameMismatch, [tlsa]));
            }
        }

        [Fact]
        public void DaneTaFullCertificateTrustsThePinnedAnchor()
        {
            using (X509Certificate2 anchor = CreateCertificate("dane-ta.example", true))
            using (X509Certificate2 other = CreateCertificate("other.example", true))
            using (X509Chain chain = BuildAsTrustAnchor(anchor))
            {
                Assert.Single(chain.ChainElements);
                Assert.Empty(chain.ChainElements[0].ChainElementStatus);

                HttpClientNetworkHandler.ValidateDane(anchor, chain, SslPolicyErrors.None, [TrustAnchor(anchor)]);
                Assert.Throws<AuthenticationException>(() => HttpClientNetworkHandler.ValidateDane(anchor, chain, SslPolicyErrors.None, [TrustAnchor(other)]));
            }
        }

        [Fact]
        public void DaneTaFullCertificateDoesNotAcceptADifferentTrustedCertificate()
        {
            using (X509Certificate2 anchor = CreateCertificate("dane-ta.example", true))
            using (X509Certificate2 trusted = FindTrustedRoot())
            using (X509Chain chain = new X509Chain())
            {
                Assert.NotNull(trusted);

                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                Assert.True(chain.Build(trusted));
                Assert.Empty(chain.ChainElements[0].ChainElementStatus);

                Assert.Throws<AuthenticationException>(() => HttpClientNetworkHandler.ValidateDane(trusted, chain, SslPolicyErrors.None, [TrustAnchor(anchor)]));
            }
        }

        static X509Chain BuildAsTrustAnchor(X509Certificate2 certificate)
        {
            X509Chain chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(certificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            Assert.True(chain.Build(certificate));
            return chain;
        }

        static DnsTLSARecordData DaneEndEntity(X509Certificate2 certificate)
        {
            byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, certificate);
            return new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_EE, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);
        }

        static DnsTLSARecordData TrustAnchor(X509Certificate2 certificate)
        {
            byte[] association = DnsTLSARecordData.GetCertificateAssociatedData(DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, certificate);
            return new DnsTLSARecordData(DnsTLSACertificateUsage.DANE_TA, DnsTLSASelector.Cert, DnsTLSAMatchingType.Full, association);
        }

        static X509Certificate2 CreateCertificate(string commonName, bool certificateAuthority)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority, false, 0, certificateAuthority));

                using (X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2)))
                    return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
            }
        }

        static X509Certificate2 FindTrustedRoot()
        {
            StoreLocation[] locations = new StoreLocation[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser };

            foreach (StoreLocation location in locations)
            {
                try
                {
                    using (X509Store store = new X509Store(StoreName.Root, location))
                    {
                        store.Open(OpenFlags.ReadOnly);

                        foreach (X509Certificate2 certificate in store.Certificates)
                        {
                            if ((certificate.NotBefore > DateTime.Now) || (certificate.NotAfter < DateTime.Now))
                                continue;

                            byte[] raw = certificate.RawData;
                            X509Certificate2 copy = X509CertificateLoader.LoadCertificate(raw);

                            using (X509Chain chain = new X509Chain())
                            {
                                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                                chain.ChainPolicy.DisableCertificateDownloads = true;

                                if (chain.Build(copy) && (chain.ChainElements.Count > 0) && (chain.ChainElements[0].ChainElementStatus.Length == 0))
                                    return copy;
                            }

                            copy.Dispose();
                        }
                    }
                }
                catch (Exception)
                { }
            }

            return null;
        }
    }
}
