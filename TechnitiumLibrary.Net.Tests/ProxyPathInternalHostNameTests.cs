using System.Net.Mail;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // When a proxy resolves names remotely the resolved-address filter cannot run, so internal host names must be rejected by name.
    public sealed class ProxyPathInternalHostNameTests
    {
        [Theory]
        [InlineData("metadata.goog")]
        [InlineData("metadata")]
        [InlineData("instance-data")]
        [InlineData("tracker")]
        [InlineData("tracker.lan")]
        [InlineData("tracker.internal")]
        [InlineData("tracker.local")]
        [InlineData("tracker.home.arpa")]
        [InlineData("localhost")]
        [InlineData("a.localhost")]
        [InlineData("ip6-localhost")]
        [InlineData("metadata.goog.")]
        public async Task TrackerProxyPathRejectsInternalHostNames(string host)
        {
            await Assert.ThrowsAsync<TrackerClientException>(() => TrackerClient.EnsureTrackerHostAllowedAsync(host, resolveHostnames: false));
        }

        [Theory]
        [InlineData("example.com")]
        [InlineData("tracker.example.org")]
        [InlineData("tracker.example.org.")]
        [InlineData("8.8.8.8")]
        public async Task TrackerProxyPathStillAllowsPublicHostNames(string host)
        {
            await TrackerClient.EnsureTrackerHostAllowedAsync(host, resolveHostnames: false);
        }

        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("169.254.169.254")]
        public async Task TrackerProxyPathStillRejectsPrivateLiterals(string host)
        {
            await Assert.ThrowsAsync<TrackerClientException>(() => TrackerClient.EnsureTrackerHostAllowedAsync(host, resolveHostnames: false));
        }

        [Theory]
        [InlineData("metadata.goog")]
        [InlineData("mx")]
        [InlineData("mail.lan")]
        [InlineData("mail.internal")]
        [InlineData("mail.corp")]
        [InlineData("localhost")]
        [InlineData("mail.localhost")]
        public void SmtpProxyPathRejectsInternalHostNames(string host)
        {
            Assert.Throws<SmtpException>(() => SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve(host, allowPrivate: false));
        }

        [Theory]
        [InlineData("example.com")]
        [InlineData("mx.example.com")]
        [InlineData("mx.example.com.")]
        public void SmtpProxyPathStillAllowsPublicHostNames(string host)
        {
            SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve(host, allowPrivate: false);
        }

        [Theory]
        [InlineData("metadata.goog")]
        [InlineData("mail.lan")]
        [InlineData("mx")]
        public void SmtpProxyPathAllowsInternalHostNamesWhenPrivateIsOptedIn(string host)
        {
            SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve(host, allowPrivate: true);
        }

        [Theory]
        [InlineData("10.0.0.1.nip.io")]
        [InlineData("10.0.0.5.nip.io")]
        [InlineData("169.254.169.254.xip.io")]
        [InlineData("app.169.254.169.254.nip.io")]
        [InlineData("127.0.0.1.sslip.io")]
        [InlineData("192.168.1.1.nip.io")]
        [InlineData("10-0-0-5.sslip.io")]
        [InlineData("app-127-0-0-1.nip.io")]
        [InlineData("169-254-169-254.sslip.io")]
        [InlineData("fe80--1.sslip.io")]
        [InlineData("0-0-0-0-0-0-0-1.sslip.io")]
        public async Task TrackerProxyPathRejectsEmbeddedPrivateHosts(string host)
        {
            await Assert.ThrowsAsync<TrackerClientException>(() => TrackerClient.EnsureTrackerHostAllowedAsync(host, resolveHostnames: false));
        }

        [Theory]
        [InlineData("8.8.8.8.nip.io")]
        [InlineData("1.1.1.1.sslip.io")]
        [InlineData("8-8-8-8.sslip.io")]
        [InlineData("2001-4860-4860--8888.sslip.io")]
        public async Task TrackerProxyPathAllowsPublicWildcardDnsHosts(string host)
        {
            await TrackerClient.EnsureTrackerHostAllowedAsync(host, resolveHostnames: false);
        }

        [Theory]
        [InlineData("10.0.0.1.nip.io")]
        [InlineData("169.254.169.254.xip.io")]
        [InlineData("app.169.254.169.254.nip.io")]
        [InlineData("127.0.0.1.sslip.io")]
        [InlineData("10-0-0-5.sslip.io")]
        [InlineData("169-254-169-254.sslip.io")]
        [InlineData("fe80--1.sslip.io")]
        public void SmtpProxyPathRejectsEmbeddedPrivateHosts(string host)
        {
            Assert.Throws<SmtpException>(() => SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve(host, allowPrivate: false));
        }

        [Theory]
        [InlineData("8.8.8.8.nip.io")]
        [InlineData("1.1.1.1.sslip.io")]
        [InlineData("8-8-8-8.sslip.io")]
        public void SmtpProxyPathAllowsPublicWildcardDnsHosts(string host)
        {
            SmtpClientEx.EnsureMailExchangerHostAllowedWithoutResolve(host, allowPrivate: false);
        }
    }
}
