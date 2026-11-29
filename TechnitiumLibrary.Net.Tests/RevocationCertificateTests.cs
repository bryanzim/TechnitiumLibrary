using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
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
        public void RevocationHostsRejectLoopbackAndPrivateAddresses()
        {
            Assert.True(RevocationCertificate.IsAllowedRevocationHost("ca.example"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("localhost"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("localhost."));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("app.localhost"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("127.0.0.1"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("0.0.0.0"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("::"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("10.0.0.1"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("192.168.1.1"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("169.254.1.1"));
            Assert.False(RevocationCertificate.IsAllowedRevocationHost("100.64.1.1"));
            Assert.False(RevocationCertificate.IsAllowedRevocationAddress(IPAddress.Parse("::ffff:127.0.0.1")));
            Assert.False(RevocationCertificate.IsAllowedRevocationAddress(IPAddress.Parse("2002:7f00:1::1")));
            Assert.False(RevocationCertificate.IsAllowedRevocationAddress(IPAddress.Parse("224.0.0.1")));
            Assert.Throws<CryptoException>(() => RevocationCertificate.BuildRevocationRequestUri(new Uri("http://127.0.0.1/revoke"), "ABC"));
        }

        [Fact]
        public void SoftFailTreatsTransportFailureAsNotRevoked()
        {
            Certificate certificate = CertificateWithRevocationUrl("ABC", "https://example.com/revoke");
            FixedResponseHandler handler = new FixedResponseHandler(System.Net.HttpStatusCode.NotFound);
            RevocationCertificate revokeCert;

            Assert.False(RevocationCertificate.IsRevoked(certificate, handler, out revokeCert, softFail: true));
            Assert.Null(revokeCert);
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
        public void RevocationResponsesAreCappedAtSixtyFourKilobytes()
        {
            Assert.Equal(64 * 1024, RevocationCertificate.MaxResponseLength);
            Assert.Equal(30000, RevocationCertificate.ResponseBodyTimeoutMilliseconds);

            using (HttpClient client = RevocationCertificate.CreateHttpClient(new FixedResponseHandler(new byte[] { 0 })))
            {
                Assert.Equal(RevocationCertificate.MaxResponseLength, client.MaxResponseContentBufferSize);
            }
        }

        [Fact]
        public void ResponseBodyReadsUseAThirtySecondTimeout()
        {
            using (TimeoutProbeStream stream = new TimeoutProbeStream())
            {
                RevocationCertificate.ApplyReadTimeout(stream, RevocationCertificate.ResponseBodyTimeoutMilliseconds);
                Assert.Equal(RevocationCertificate.ResponseBodyTimeoutMilliseconds, stream.ReadTimeout);
            }
        }

        [Fact]
        public void ResponseBodyCopyTimesOutWhenTheStreamCannotSetReadTimeout()
        {
            using (HangStream source = new HangStream())
            using (MemoryStream destination = new MemoryStream())
            {
                Assert.Throws<CryptoException>(() => RevocationCertificate.CopyResponseBody(source, destination, 1024, 50));
            }
        }

        [Fact]
        public void AnOversizedRevocationBodyIsRejected()
        {
            using (MemoryStream source = new MemoryStream(new byte[48]))
            using (MemoryStream destination = new MemoryStream())
            {
                Assert.Throws<CryptoException>(() => RevocationCertificate.CopyResponseBody(source, destination, 32));
            }
        }

        [Fact]
        public void IsRevokedRejectsAnOversizedHttpBody()
        {
            Certificate certificate = CertificateWithRevocationUrl("ABC", "https://example.com/revoke");
            FixedResponseHandler handler = new FixedResponseHandler(new byte[RevocationCertificate.MaxResponseLength + 1]);
            RevocationCertificate revokeCert;

            Assert.Throws<CryptoException>(() => RevocationCertificate.IsRevoked(certificate, handler, out revokeCert));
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

        [Fact]
        public void IsValidRejectsANullSigningCertificateThatIsNotSelfSigned()
        {
            using (AsymmetricCryptoKey userKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey otherKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate user = CreateCertificate(CertificateType.User, "user-null-signer", userKey);
                RevocationCertificate revocation = new RevocationCertificate(user, "SHA256", userKey);
                Signature foreign = new Signature(user.GetHash("SHA256"), "SHA256", null, otherKey);
                typeof(Certificate).GetField("_issuerSignature", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(user, foreign);

                Assert.Null(user.IssuerSignature.SigningCertificate);
                InvalidCertificateException error = Assert.Throws<InvalidCertificateException>(() => revocation.IsValid(user));
                Assert.Contains("signing certificate", error.Message);
            }
        }

        [Fact]
        public void IsValidVerifiesASelfSignedCertificateWithItsOwnKey()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            using (AsymmetricCryptoKey otherKey = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = CreateCertificate(CertificateType.RootCA, "root-self", key);
                root.SelfSign("SHA256", key, null);
                Assert.Null(root.IssuerSignature.SigningCertificate);
                Assert.True(new RevocationCertificate(root, "SHA256", key).IsValid(root));
                Assert.False(new RevocationCertificate(root, "SHA256", otherKey).IsValid(root));

                Certificate user = CreateCertificate(CertificateType.User, "user-self", key);
                user.SelfSign("SHA256", key, null);
                Assert.Null(user.IssuerSignature.SigningCertificate);
                Assert.True(new RevocationCertificate(user, "SHA256", key).IsValid(user));
                Assert.False(new RevocationCertificate(user, "SHA256", otherKey).IsValid(user));
            }
        }

        [Fact]
        public void IsValidRejectsAnUnsignedRoot()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate root = CreateCertificate(CertificateType.RootCA, "root-unsigned", key);
                RevocationCertificate revocation = new RevocationCertificate(root, "SHA256", key);

                Assert.Null(root.IssuerSignature);
                Assert.Throws<InvalidCertificateException>(() => revocation.IsValid(root));
            }
        }

        [Fact]
        public void Version1WritePreservesTheBinaryTimestamp()
        {
            DateTime revoked = new DateTime(2024, 3, 4, 5, 6, 7, DateTimeKind.Utc).AddTicks(1234567);
            byte[] original = EncodeRevocation(1, "serial-v1", revoked, new byte[] { 9, 8, 7 }, "SHA256");
            RevocationCertificate parsed;

            using (MemoryStream stream = new MemoryStream(original, false))
                parsed = new RevocationCertificate(stream);

            Assert.Equal(revoked, parsed.RevokedOnUTC);
            Assert.Equal(DateTimeKind.Utc, parsed.RevokedOnUTC.Kind);

            byte[] rewritten = WriteRevocation(parsed);

            Assert.Equal((byte)1, rewritten[2]);
            Assert.Equal(original, rewritten);
            Assert.Equal(BitConverter.GetBytes(revoked.ToBinary()), TimestampBytes(rewritten));
            Assert.NotEqual(BitConverter.GetBytes(UnixSeconds(revoked)), TimestampBytes(rewritten));
        }

        [Fact]
        public void Version2WriteKeepsWholeUnixSeconds()
        {
            DateTime revoked = new DateTime(2024, 3, 4, 5, 6, 7, DateTimeKind.Utc);
            byte[] original = EncodeRevocation(2, "serial-v2", revoked, new byte[] { 4, 5, 6 }, "SHA256");
            RevocationCertificate parsed;

            using (MemoryStream stream = new MemoryStream(original, false))
                parsed = new RevocationCertificate(stream);

            byte[] rewritten = WriteRevocation(parsed);

            Assert.Equal((byte)2, rewritten[2]);
            Assert.Equal(original, rewritten);
            Assert.Equal(BitConverter.GetBytes(UnixSeconds(revoked)), TimestampBytes(rewritten));
            Assert.Equal(revoked, parsed.RevokedOnUTC);
        }

        [Fact]
        public void NewlyIssuedRevocationIsVersion2UnixTime()
        {
            using (AsymmetricCryptoKey key = new AsymmetricCryptoKey(AsymmetricEncryptionAlgorithm.RSA, 2048))
            {
                Certificate certificate = new Certificate(
                    CertificateType.User,
                    "issued-2",
                    new CertificateProfile("Revocation Test"),
                    CertificateCapability.UserAuthentication,
                    new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                    AsymmetricEncryptionAlgorithm.RSA,
                    key.GetPublicKey());
                RevocationCertificate revocation = new RevocationCertificate(certificate, "SHA256", key);
                byte[] raw = WriteRevocation(revocation);

                Assert.Equal((byte)2, raw[2]);
                Assert.Equal(BitConverter.GetBytes(UnixSeconds(revocation.RevokedOnUTC)), TimestampBytes(raw));
                Assert.Equal(0, revocation.RevokedOnUTC.Millisecond);
                Assert.Equal(DateTimeKind.Utc, revocation.RevokedOnUTC.Kind);
            }
        }

        static Certificate CreateCertificate(CertificateType type, string serialNumber, AsymmetricCryptoKey key)
        {
            return new Certificate(
                type,
                serialNumber,
                new CertificateProfile("Revocation Test"),
                type == CertificateType.RootCA ? CertificateCapability.SignCACertificate : CertificateCapability.UserAuthentication,
                new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                new DateTime(2035, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                AsymmetricEncryptionAlgorithm.RSA,
                key.GetPublicKey());
        }

        static byte[] WriteRevocation(RevocationCertificate revocation)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                revocation.WriteTo(stream);
                return stream.ToArray();
            }
        }

        static byte[] TimestampBytes(byte[] raw)
        {
            int offset = 4 + raw[3];
            byte[] timestamp = new byte[8];
            Buffer.BlockCopy(raw, offset, timestamp, 0, timestamp.Length);
            return timestamp;
        }

        static ulong UnixSeconds(DateTime revokedOnUtc)
        {
            return Convert.ToUInt64((revokedOnUtc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);
        }

        static byte[] EncodeRevocation(byte version, string serialNumber, DateTime revokedOnUtc, byte[] signature, string hashAlgorithm)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                BinaryWriter writer = new BinaryWriter(stream);
                writer.Write(Encoding.ASCII.GetBytes("RC"));
                writer.Write(version);
                byte[] serial = Encoding.UTF8.GetBytes(serialNumber);
                writer.Write((byte)serial.Length);
                writer.Write(serial);

                if (version == 1)
                    writer.Write(revokedOnUtc.ToBinary());
                else
                    writer.Write(UnixSeconds(revokedOnUtc));

                writer.Write((ushort)signature.Length);
                writer.Write(signature);
                byte[] hash = Encoding.ASCII.GetBytes(hashAlgorithm);
                writer.Write((byte)hash.Length);
                writer.Write(hash);
                writer.Flush();
                return stream.ToArray();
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

        sealed class TimeoutProbeStream : Stream
        {
            int _readTimeout = -1;

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override bool CanTimeout
            { get { return true; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override int ReadTimeout
            {
                get { return _readTimeout; }
                set { _readTimeout = value; }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return 0;
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }

        sealed class HangStream : Stream
        {
            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override bool CanTimeout
            { get { return false; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException("Sync read must not be used for hang streams.");
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                return new ValueTask<int>(ReadAsync(Array.Empty<byte>(), 0, 0, cancellationToken));
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }

        sealed class FixedResponseHandler : HttpMessageHandler
        {
            readonly byte[] _body;
            readonly HttpStatusCode _statusCode;

            public FixedResponseHandler(byte[] body)
                : this(body, HttpStatusCode.OK)
            { }

            public FixedResponseHandler(HttpStatusCode statusCode)
                : this(Array.Empty<byte>(), statusCode)
            { }

            public FixedResponseHandler(byte[] body, HttpStatusCode statusCode)
            {
                _body = body;
                _statusCode = statusCode;
            }

            public Uri RequestUri
            { get; private set; }

            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                RequestUri = request.RequestUri;

                HttpResponseMessage response = new HttpResponseMessage(_statusCode);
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
