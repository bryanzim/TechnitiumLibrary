using System;
using System.Net.Http;
using System.Reflection;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Http3DohTargetHostTests
    {
        [Fact]
        public void Http3SslTargetHostIsTheDohHostname()
        {
            Assert.Equal("dns.example.com", HttpsClientConnection.Http3SslTargetHost(new Uri("h3://dns.example.com/dns-query")));
            Assert.Equal("2001:db8::1", HttpsClientConnection.Http3SslTargetHost(new Uri("h3://[2001:db8::1]/dns-query")));
        }

        [Fact]
        public void Http3HandlerUsesTheDohHostnameForTls()
        {
            using (HttpsClientConnection connection = new HttpsClientConnection(new NameServerAddress(new Uri("h3://dns.example.com/dns-query")), null))
            {
                SocketsHttpHandler handler = FindHandler(connection);

                Assert.Equal("dns.example.com", handler.SslOptions.TargetHost);
                Assert.False(handler.AllowAutoRedirect);
            }
        }

        [Fact]
        public void Http2HandlerLeavesTargetHostUnsetAndDisablesRedirects()
        {
            using (HttpsClientConnection connection = new HttpsClientConnection(new NameServerAddress(new Uri("https://dns.example.com/dns-query")), null))
            {
                SocketsHttpHandler handler = FindHandler(connection);

                Assert.True(string.IsNullOrEmpty(handler.SslOptions.TargetHost));
                Assert.False(handler.AllowAutoRedirect);
            }
        }

        [Fact]
        public void DohResponsesAreCappedAtTheDnsMessageMaximum()
        {
            using (HttpsClientConnection connection = new HttpsClientConnection(new NameServerAddress(new Uri("https://dns.example.com/dns-query")), null))
            {
                HttpClient client = FindHttpClient(connection);

                Assert.Equal(HttpsClientConnection.MaxDnsMessageLength, client.MaxResponseContentBufferSize);
                Assert.Equal(65535, HttpsClientConnection.MaxDnsMessageLength);
            }
        }

        static HttpClient FindHttpClient(HttpsClientConnection connection)
        {
            return (HttpClient)typeof(HttpsClientConnection).GetField("_httpClient", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(connection);
        }

        static SocketsHttpHandler FindHandler(HttpsClientConnection connection)
        {
            object client = FindHttpClient(connection);
            HttpMessageHandler handler = null;

            for (Type type = client.GetType(); (type != null) && (handler == null); type = type.BaseType)
            {
                FieldInfo field = type.GetField("_handler", BindingFlags.Instance | BindingFlags.NonPublic);
                if (field != null)
                    handler = field.GetValue(client) as HttpMessageHandler;
            }

            while (handler is DelegatingHandler delegating)
                handler = delegating.InnerHandler;

            return Assert.IsType<SocketsHttpHandler>(handler);
        }
    }
}
