using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using TechnitiumLibrary.Net.Mail;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class BypassedDestinationSsrfTests
    {
        static SocksProxy CreateProxy(params string[] bypass)
        {
            SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));
            proxy.BypassList = Array.ConvertAll(bypass, v => new NetProxyBypassItem(v));
            return proxy;
        }

        static Func<string, CancellationToken, Task<IPAddress[]>> Resolver(string address)
        {
            return (host, token) => Task.FromResult(new[] { IPAddress.Parse(address) });
        }

        [Fact]
        public void TrackerConnectsDirectlyOnlyWithoutAProxyOrWhenBypassed()
        {
            using SocksProxy proxy = CreateProxy("tracker.example");

            Assert.True(HttpTrackerClient.ConnectsDirectly(null, new Uri("http://tracker.example/announce")));
            Assert.True(HttpTrackerClient.ConnectsDirectly(proxy, new Uri("http://tracker.example/announce")));
            Assert.True(HttpTrackerClient.ConnectsDirectly(proxy, new Uri("http://a.tracker.example/announce")));
            Assert.False(HttpTrackerClient.ConnectsDirectly(proxy, new Uri("http://other.example/announce")));
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("10.0.0.7")]
        [InlineData("192.168.1.1")]
        [InlineData("::1")]
        public async Task ABypassedTrackerHostnameResolvingToAPrivateAddressIsRefused(string resolved)
        {
            await Assert.ThrowsAsync<TrackerClientException>(() =>
                HttpTrackerClient.ConnectFilteredAsync(new DnsEndPoint("tracker.example", 80), Resolver(resolved), CancellationToken.None));
        }

        [Fact]
        public async Task ABypassedTrackerHostnameWithAnyPrivateResultIsRefused()
        {
            Func<string, CancellationToken, Task<IPAddress[]>> mixed = (h, t) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Parse("127.0.0.1") });

            await Assert.ThrowsAsync<TrackerClientException>(() =>
                HttpTrackerClient.ConnectFilteredAsync(new DnsEndPoint("tracker.example", 80), mixed, CancellationToken.None));
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("localhost")]
        [InlineData("10.1.1.1")]
        public async Task ATrackerLiteralOrLocalHostIsRefusedWithoutResolving(string host)
        {
            bool resolved = false;

            await Assert.ThrowsAsync<TrackerClientException>(() =>
                HttpTrackerClient.ConnectFilteredAsync(new DnsEndPoint(host, 80), (h, t) => { resolved = true; return Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }); }, CancellationToken.None));

            Assert.False(resolved);
        }

        [Fact]
        public void ABypassedMailExchangerMustBeResolvedAndFilteredLocally()
        {
            using SocksProxy proxy = CreateProxy("corp.example", "10.0.0.0/8");

            Assert.False(SmtpClientEx.ShouldResolveMailExchangerLocally(proxy, "mx.example.com"));
            Assert.True(SmtpClientEx.ShouldResolveMailExchangerLocally(proxy, "mx.corp.example"));
            Assert.True(SmtpClientEx.ShouldResolveMailExchangerLocally(proxy, "corp.example."));

            Assert.True(SmtpClientEx.IsMailExchangerBypassed(proxy, "mx.corp.example"));
            Assert.True(SmtpClientEx.IsMailExchangerBypassed(proxy, "10.1.2.3"));
            Assert.False(SmtpClientEx.IsMailExchangerBypassed(proxy, "mx.example.com"));
            Assert.False(SmtpClientEx.IsMailExchangerBypassed(null, "mx.corp.example"));
        }

        [Fact]
        public async Task ABypassedMailExchangerResolvingToAPrivateAddressIsRejectedOnTheLocalPath()
        {
            // The bypass decision routes the host to ResolveAllowedMailExchangerAsync; "localhost" / literals are refused there.
            await Assert.ThrowsAsync<System.Net.Mail.SmtpException>(() => SmtpClientEx.ResolveAllowedMailExchangerAsync("localhost", allowPrivate: false));
            await Assert.ThrowsAsync<System.Net.Mail.SmtpException>(() => SmtpClientEx.ResolveAllowedMailExchangerAsync("127.0.0.1", allowPrivate: false));
        }
    }
}
