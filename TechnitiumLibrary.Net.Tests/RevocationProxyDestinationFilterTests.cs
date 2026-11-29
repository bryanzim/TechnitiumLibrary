using System;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using TechnitiumLibrary.Security.Cryptography;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RevocationProxyDestinationFilterTests
    {
        static Func<string, CancellationToken, Task<IPAddress[]>> Resolver(params string[] addresses)
        {
            IPAddress[] parsed = Array.ConvertAll(addresses, IPAddress.Parse);
            return (host, token) => Task.FromResult(parsed);
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.1.2.3")]
        [InlineData("192.168.0.5")]
        [InlineData("169.254.169.254")]
        [InlineData("::1")]
        [InlineData("::ffff:127.0.0.1")]
        public async Task AHostnameResolvingToAPrivateAddressIsRejected(string resolved)
        {
            await Assert.ThrowsAsync<CryptoException>(() =>
                RevocationCertificate.EnsureDestinationAllowedAsync(new Uri("https://ca.example/revoke"), Resolver(resolved), CancellationToken.None));
        }

        [Fact]
        public async Task AHostnameResolvingToAnyPrivateAddressAmongPublicOnesIsRejected()
        {
            await Assert.ThrowsAsync<CryptoException>(() =>
                RevocationCertificate.EnsureDestinationAllowedAsync(new Uri("https://ca.example/revoke"), Resolver("93.184.216.34", "127.0.0.1"), CancellationToken.None));
        }

        [Fact]
        public async Task AHostnameResolvingToNothingOrFailingToResolveIsRejected()
        {
            await Assert.ThrowsAsync<CryptoException>(() =>
                RevocationCertificate.EnsureDestinationAllowedAsync(new Uri("https://ca.example/revoke"), Resolver(), CancellationToken.None));

            await Assert.ThrowsAsync<CryptoException>(() =>
                RevocationCertificate.EnsureDestinationAllowedAsync(new Uri("https://ca.example/revoke"), (h, t) => throw new SocketException(), CancellationToken.None));
        }

        [Fact]
        public async Task AHostnameResolvingOnlyToPublicAddressesIsAllowed()
        {
            await RevocationCertificate.EnsureDestinationAllowedAsync(new Uri("https://ca.example/revoke"), Resolver("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"), CancellationToken.None);
        }

        [Theory]
        [InlineData("http://127.0.0.1/revoke")]
        [InlineData("http://localhost/revoke")]
        [InlineData("http://10.0.0.1/revoke")]
        public async Task LiteralAndLocalHostsAreRejectedWithoutResolving(string url)
        {
            bool resolved = false;

            await Assert.ThrowsAsync<CryptoException>(() =>
                RevocationCertificate.EnsureDestinationAllowedAsync(new Uri(url), (h, t) => { resolved = true; return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }); }, CancellationToken.None));

            Assert.False(resolved);
        }

        [Fact]
        public async Task TheProxyHandlerRejectsALoopbackResolvingHostBeforeAnyRequestIsSent()
        {
            using (ProbeProxy proxy = new ProbeProxy())
            using (HttpMessageHandler handler = RevocationCertificate.CreateSecureMessageHandler(proxy, Resolver("127.0.0.1")))
            using (HttpClient client = new HttpClient(handler, disposeHandler: false))
            {
                await Assert.ThrowsAsync<CryptoException>(() => client.GetAsync("http://ca.example/revoke"));

                using (HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "http://ca.example/revoke"))
                    Assert.Throws<CryptoException>(() => client.Send(request));

                Assert.Equal(0, proxy.ConnectCount);
            }
        }

        [Fact]
        public void WithoutAProxyTheSecureHandlerIsTheDirectConnectHandler()
        {
            using (HttpMessageHandler handler = RevocationCertificate.CreateSecureMessageHandler(null))
                Assert.IsType<SocketsHttpHandler>(handler);
        }

        sealed class ProbeProxy : NetProxy
        {
            int _connectCount;

            public ProbeProxy()
                : base(NetProxyType.Http, new IPEndPoint(IPAddress.Loopback, 9))
            { }

            public int ConnectCount
            { get { return _connectCount; } }

            protected override Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref _connectCount);
                throw new NotSupportedException();
            }
        }
    }
}
