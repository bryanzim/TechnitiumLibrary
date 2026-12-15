using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DohContentTypeTests
    {
        sealed class StubHandler : HttpMessageHandler
        {
            readonly string _contentType;
            readonly byte[] _body;
            readonly HttpStatusCode _statusCode;

            public StubHandler(string contentType, byte[] body, HttpStatusCode statusCode = HttpStatusCode.OK)
            {
                _contentType = contentType;
                _body = body;
                _statusCode = statusCode;
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                HttpResponseMessage response = new HttpResponseMessage(_statusCode);
                response.Content = new ByteArrayContent(_body);

                if (_contentType != null)
                    response.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(_contentType);

                return Task.FromResult(response);
            }
        }

        static DnsDatagram Query()
        {
            return new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                new[] { new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN) });
        }

        static byte[] ResponseBody()
        {
            DnsDatagram response = new DnsDatagram(0x1234, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                new[] { new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN) },
                new[] { new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1"))) });

            return DnsWire.Write(response);
        }

        static HttpsClientConnection Connection(HttpMessageHandler handler)
        {
            HttpsClientConnection connection = new HttpsClientConnection(new NameServerAddress(new Uri("http://127.0.0.1/dns-query"), true), null);
            FieldInfo field = typeof(HttpsClientConnection).GetField("_httpClient", BindingFlags.Instance | BindingFlags.NonPublic);
            HttpClient original = (HttpClient)field.GetValue(connection);
            field.SetValue(connection, new HttpClient(handler));
            original.Dispose();
            return connection;
        }

        [Theory]
        [InlineData("application/dns-message")]
        [InlineData("application/dns-message; charset=utf-8")]
        [InlineData("Application/DNS-Message")]
        public async Task DnsMessageContentTypeIsAccepted(string contentType)
        {
            using (HttpsClientConnection connection = Connection(new StubHandler(contentType, ResponseBody())))
            {
                DnsDatagram response = await connection.QueryAsync(Query(), 5000, 1, CancellationToken.None);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.Single(response.Answer);
            }
        }

        [Theory]
        [InlineData("text/plain")]
        [InlineData("application/dns-json")]
        [InlineData(null)]
        public async Task OtherContentTypeIsNotADnsResponse(string contentType)
        {
            using (HttpsClientConnection connection = Connection(new StubHandler(contentType, ResponseBody())))
            {
                await Assert.ThrowsAsync<DnsClientNoResponseException>(() => connection.QueryAsync(Query(), 5000, 1, CancellationToken.None));
            }
        }

        [Theory]
        [InlineData(HttpStatusCode.BadRequest)]
        [InlineData(HttpStatusCode.Forbidden)]
        [InlineData(HttpStatusCode.InternalServerError)]
        [InlineData(HttpStatusCode.ServiceUnavailable)]
        public async Task NonSuccessHttpStatusFailsEnsureSuccessStatusCode(HttpStatusCode statusCode)
        {
            using (HttpsClientConnection connection = Connection(new StubHandler("application/dns-message", ResponseBody(), statusCode)))
            {
                HttpRequestException ex = await Assert.ThrowsAsync<HttpRequestException>(() => connection.QueryAsync(Query(), 5000, 1, CancellationToken.None));
                Assert.Contains(((int)statusCode).ToString(), ex.Message);
            }
        }
    }
}

