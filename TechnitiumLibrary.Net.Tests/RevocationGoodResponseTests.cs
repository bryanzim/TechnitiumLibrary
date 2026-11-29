using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RevocationGoodResponseTests
    {
        static readonly Uri RevocationUri = new Uri("https://ca.example/revoke");

        [Fact]
        public void FreshSignedGoodResponseMeansNotRevoked()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Good(pki, DateTime.UtcNow);

                bool revoked = RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out RevocationCertificate revokeCert);

                Assert.False(revoked);
                Assert.Null(revokeCert);
            }
        }

        [Fact]
        public void StaleGoodResponseIsRejected()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Good(pki, DateTime.UtcNow.AddHours(-2));

                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() =>
                    RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _));

                Assert.Contains("fresh", error.Message);
            }
        }

        [Fact]
        public void GoodResponseFromTheFutureIsRejected()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Good(pki, DateTime.UtcNow.AddHours(1));

                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _));
            }
        }

        [Fact]
        public void MaxAgeIsConfigurable()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Good(pki, DateTime.UtcNow.AddHours(-2));

                Assert.False(RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _, maxGoodResponseAge: TimeSpan.FromHours(3)));
            }
        }

        [Fact]
        public void GoodResponseSignedByAnotherKeyIsRejected()
        {
            using (Pki pki = new Pki())
            using (AsymmetricCryptoKey attacker = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                byte[] body = Write(new RevocationGoodResponse(pki.User, "SHA256", attacker), withStatus: true);

                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() =>
                    RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _));

                Assert.Contains("signature", error.Message);
            }
        }

        [Fact]
        public void GoodResponseForAnotherSerialIsRejected()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Write(new RevocationGoodResponse(pki.Other, "SHA256", pki.CaKey), withStatus: true);

                Assert.Throws<CryptoException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _));
            }
        }

        [Fact]
        public void TamperedTimestampBreaksTheSignature()
        {
            using (Pki pki = new Pki())
            {
                byte[] body = Good(pki, DateTime.UtcNow.AddHours(-2));

                // status(1) + "RG"(2) + version(1) + serialLen(1) + serial, then the 8 byte timestamp
                int timestampOffset = 1 + 2 + 1 + 1 + body[4];
                ulong forged = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                Buffer.BlockCopy(BitConverter.GetBytes(forged), 0, body, timestampOffset, 8);

                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() =>
                    RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out _));

                Assert.Contains("signature", error.Message);
            }
        }

        [Fact]
        public void UnsignedStatusZeroIsStillRejected()
        {
            using (Pki pki = new Pki())
            {
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(new byte[] { 0 }), out _));
            }
        }

        [Fact]
        public void SignedRevocationStillReportsRevoked()
        {
            using (Pki pki = new Pki())
            {
                RevocationCertificate revocation = new RevocationCertificate(pki.User, "SHA256", pki.CaKey);
                byte[] body;
                using (MemoryStream s = new MemoryStream())
                {
                    revocation.WriteFoundServerResponseTo(s);
                    body = s.ToArray();
                }

                Assert.True(RevocationCertificate.IsRevoked(pki.User, new FixedHandler(body), out RevocationCertificate revokeCert));
                Assert.NotNull(revokeCert);
            }
        }

        [Fact]
        public void RevocationPayloadCannotBePassedOffAsGoodAndViceVersa()
        {
            using (Pki pki = new Pki())
            {
                RevocationCertificate revocation = new RevocationCertificate(pki.User, "SHA256", pki.CaKey);
                byte[] revocationBody;
                using (MemoryStream s = new MemoryStream())
                {
                    revocation.WriteFoundServerResponseTo(s);
                    revocationBody = s.ToArray();
                }

                byte[] asGood = (byte[])revocationBody.Clone();
                asGood[0] = 2;
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(asGood), out _));

                byte[] goodBody = Good(pki, DateTime.UtcNow);
                byte[] asRevocation = (byte[])goodBody.Clone();
                asRevocation[0] = 1;
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(asRevocation), out _));
            }
        }

        [Fact]
        public void ParseRevocationResponseDoesNotAcceptAGoodAssertion()
        {
            using (Pki pki = new Pki())
            using (MemoryStream s = new MemoryStream(Good(pki, DateTime.UtcNow)))
            {
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.ParseRevocationResponse(s));
            }
        }

        [Fact]
        public void GoodResponseRoundTripsOnTheWire()
        {
            using (Pki pki = new Pki())
            {
                RevocationGoodResponse original = new RevocationGoodResponse(pki.User, "SHA256", pki.CaKey);
                byte[] payload = Write(original, withStatus: false);

                RevocationGoodResponse copy;
                using (MemoryStream s = new MemoryStream(payload, false))
                    copy = new RevocationGoodResponse(s);

                Assert.Equal(original.SerialNumber, copy.SerialNumber);
                Assert.Equal(original.ProducedOnUTC, copy.ProducedOnUTC);
                Assert.Equal(original.Signature, copy.Signature);
                Assert.True(copy.IsValid(pki.User));
                Assert.True(copy.IsFresh(DateTime.UtcNow, RevocationGoodResponse.DefaultMaxAge));
                Assert.Equal(payload, Write(copy, withStatus: false));
            }
        }

        [Fact]
        public void FreshnessWindowBounds()
        {
            using (Pki pki = new Pki())
            {
                DateTime now = new DateTime(2030, 1, 1, 12, 0, 0, DateTimeKind.Utc);
                RevocationGoodResponse response = new RevocationGoodResponse(pki.User, "SHA256", pki.CaKey, now);

                Assert.True(response.IsFresh(now, TimeSpan.FromMinutes(1)));
                Assert.True(response.IsFresh(now.AddMinutes(1), TimeSpan.FromMinutes(1)));
                Assert.False(response.IsFresh(now.AddMinutes(2), TimeSpan.FromMinutes(1)));
                Assert.True(response.IsFresh(now.AddMinutes(-4), TimeSpan.FromMinutes(1))); //within clock skew
                Assert.False(response.IsFresh(now.AddMinutes(-6), TimeSpan.FromMinutes(1)));
                Assert.False(response.IsFresh(now, TimeSpan.Zero));
            }
        }

        [Fact]
        public void SoftFailFalseFailsClosedOnNotFoundAndEmptyBodies()
        {
            using (Pki pki = new Pki())
            {
                Assert.Throws<HttpRequestException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(Array.Empty<byte>(), HttpStatusCode.NotFound), out _, softFail: false));
                Assert.Throws<EndOfStreamException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(Array.Empty<byte>()), out _, softFail: false));
            }
        }

        [Fact]
        public void SoftFailTrueDoesNotCoverBadSignedContent()
        {
            using (Pki pki = new Pki())
            using (AsymmetricCryptoKey attacker = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                byte[] forged = Write(new RevocationGoodResponse(pki.User, "SHA256", attacker), withStatus: true);
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(forged), out _, softFail: true));

                byte[] stale = Good(pki, DateTime.UtcNow.AddDays(-1));
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(stale), out _, softFail: true));

                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(pki.User, new FixedHandler(new byte[] { 0 }), out _, softFail: true));
            }
        }

        static byte[] Good(Pki pki, DateTime producedOnUtc)
        {
            return Write(new RevocationGoodResponse(pki.User, "SHA256", pki.CaKey, producedOnUtc), withStatus: true);
        }

        static byte[] Write(RevocationGoodResponse response, bool withStatus)
        {
            using (MemoryStream s = new MemoryStream())
            {
                if (withStatus)
                    response.WriteServerResponseTo(s);
                else
                    response.WriteTo(s);

                return s.ToArray();
            }
        }

        sealed class Pki : IDisposable
        {
            readonly AsymmetricCryptoKey _rootKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            readonly AsymmetricCryptoKey _userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);

            public AsymmetricCryptoKey CaKey { get; } = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048);
            public Certificate User { get; }
            public Certificate Other { get; }

            public Pki()
            {
                Certificate root = new Certificate(CertificateType.RootCA, "root", new CertificateProfile("Root"), CertificateCapability.SignCACertificate,
                    new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _rootKey.GetPublicKey());
                root.SelfSign("SHA256", _rootKey, null);

                Certificate ca = new Certificate(CertificateType.CA, "ca", new CertificateProfile("CA"), CertificateCapability.SignAnyUserCertificate,
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2039, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, CaKey.GetPublicKey());
                ca.Sign("SHA256", root, _rootKey, null);

                User = NewUser("user-1", ca);
                Other = NewUser("user-2", ca);
            }

            Certificate NewUser(string serial, Certificate ca)
            {
                Certificate user = new Certificate(CertificateType.User, serial, new CertificateProfile("User"), CertificateCapability.UserAuthentication,
                    new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2038, 1, 1, 0, 0, 0, DateTimeKind.Utc), AsymmetricEncryptionAlgorithm.RSA, _userKey.GetPublicKey());
                user.Sign("SHA256", ca, CaKey, RevocationUri);
                return user;
            }

            public void Dispose()
            {
                _rootKey.Dispose();
                _userKey.Dispose();
                CaKey.Dispose();
            }
        }

        sealed class FixedHandler : HttpMessageHandler
        {
            readonly byte[] _body;
            readonly HttpStatusCode _status;

            public FixedHandler(byte[] body, HttpStatusCode status = HttpStatusCode.OK)
            {
                _body = body;
                _status = status;
            }

            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                return new HttpResponseMessage(_status) { Content = new ByteArrayContent(_body) };
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                return Task.FromResult(Send(request, cancellationToken));
            }
        }
    }
}
