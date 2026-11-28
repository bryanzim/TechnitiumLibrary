using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RevocationCertificateTests
    {
        [Fact]
        public void RequestUriAppendsAnEncodedSerial()
        {
            Uri uri = RevocationCertificate.BuildRevocationRequestUri(new Uri("https://ca.example/revocation"), "ABC");

            Assert.Equal("https://ca.example/revocation?sn=ABC", uri.AbsoluteUri);
        }

        [Fact]
        public void RequestUriKeepsAnExistingQuery()
        {
            Uri uri = RevocationCertificate.BuildRevocationRequestUri(new Uri("https://ca.example/revocation?token=1"), "a/b c");

            Assert.Equal("https://ca.example/revocation?token=1&sn=a%2Fb%20c", uri.AbsoluteUri);
        }

        [Fact]
        public void RequestUriKeepsANonDefaultPort()
        {
            Uri uri = RevocationCertificate.BuildRevocationRequestUri(new Uri("http://ca.example:8080/revocation?x=1"), "a+b=c");

            Assert.Equal("http://ca.example:8080/revocation?x=1&sn=a%2Bb%3Dc", uri.AbsoluteUri);
        }

        [Theory]
        [InlineData("ftp://ca.example/revocation")]
        [InlineData("file:///C:/revocation")]
        public void RequestUriRejectsNonHttpSchemes(string revocationUrl)
        {
            Assert.Throws<CryptoException>(() => RevocationCertificate.BuildRevocationRequestUri(new Uri(revocationUrl), "ABC"));
        }

        [Fact]
        public void UnsignedNotFoundResponseFailsClosed()
        {
            using (MemoryStream response = new MemoryStream(new byte[] { 0 }))
            {
                Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.ParseRevocationResponse(response));
            }
        }

        [Fact]
        public void IsRevokedRejectsAnUnsignedNotFoundBody()
        {
            Certificate certificate = CertificateWithRevocationUrl("a/b c", "https://example.com/revoke?token=1");
            FixedResponseHandler handler = new FixedResponseHandler(new byte[] { 0 });
            RevocationCertificate revokeCert;

            Assert.Throws<InvalidCertificateException>(() => RevocationCertificate.IsRevoked(certificate, handler, out revokeCert));
            Assert.Equal("https://example.com/revoke?token=1&sn=a%2Fb%20c", handler.RequestUri.AbsoluteUri);
        }

        [Fact]
        public void IsRevokedDoesNotFetchANonHttpUrl()
        {
            Certificate certificate = CertificateWithRevocationUrl("ABC", "file:///C:/revocation");
            FixedResponseHandler handler = new FixedResponseHandler(new byte[] { 0 });
            RevocationCertificate revokeCert;

            Assert.Throws<CryptoException>(() => RevocationCertificate.IsRevoked(certificate, handler, out revokeCert));
            Assert.Null(handler.RequestUri);
        }

        [Fact]
        public void UnsignedNotFoundCanNoLongerBeWritten()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                Assert.Throws<NotSupportedException>(() => RevocationCertificate.WriteNotFoundServerResponseTo(stream));
                Assert.Equal(0, stream.Length);
            }
        }

        static Certificate CertificateWithRevocationUrl(string serialNumber, string revocationUrl)
        {
            Certificate unsigned = new Certificate(
                CertificateType.User,
                serialNumber,
                new CertificateProfile("Revocation Test"),
                CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                "<RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>");

            byte[] raw;

            using (MemoryStream written = new MemoryStream())
            {
                unsigned.WriteTo(written);
                raw = written.ToArray();
            }

            if ((raw.Length < 2) || (raw[raw.Length - 1] != 0) || (raw[raw.Length - 2] != 0))
                throw new InvalidOperationException("Unexpected unsigned certificate trailer.");

            byte[] uri = Encoding.UTF8.GetBytes(revocationUrl);
            byte[] patched = new byte[raw.Length - 2 + 1 + uri.Length + 1];
            Buffer.BlockCopy(raw, 0, patched, 0, raw.Length - 2);
            patched[raw.Length - 2] = (byte)uri.Length;
            Buffer.BlockCopy(uri, 0, patched, raw.Length - 1, uri.Length);
            patched[patched.Length - 1] = 0;

            using (MemoryStream patchedStream = new MemoryStream(patched, false))
                return new Certificate(patchedStream);
        }

        sealed class FixedResponseHandler : HttpMessageHandler
        {
            readonly byte[] _body;

            public FixedResponseHandler(byte[] body)
            {
                _body = body;
            }

            public Uri RequestUri
            { get; private set; }

            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                RequestUri = request.RequestUri;

                HttpResponseMessage response = new HttpResponseMessage(HttpStatusCode.OK);
                response.Content = new ByteArrayContent(_body);
                return response;
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                return Task.FromResult(Send(request, cancellationToken));
            }
        }
    }
}
