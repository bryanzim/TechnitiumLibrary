using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpTrackerProxyHostPolicyTests
    {
        static readonly IPEndPoint ClientEP = new IPEndPoint(IPAddress.Parse("198.51.100.20"), 6881);

        static int GetClosedTcpPort()
        {
            using (Socket probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                return ((IPEndPoint)probe.LocalEndPoint).Port;
            }
        }

        static UdpTrackerClient CreateProxiedClient(string host)
        {
            UdpTrackerClient client = new UdpTrackerClient(new Uri("udp://" + host + ":6969/announce"), new byte[20], new TrackerClientID(new byte[20], new byte[4], "test", "", 50, true, false), 0);
            client.Proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, GetClosedTcpPort()));
            return client;
        }

        [Theory]
        [InlineData("metadata.goog")]
        [InlineData("tracker.lan")]
        [InlineData("tracker.internal")]
        [InlineData("tracker")]
        [InlineData("localhost")]
        [InlineData("169.254.169.254")]
        public async Task ProxyPathRejectsInternalHostsBeforeAssociating(string host)
        {
            UdpTrackerClient client = CreateProxiedClient(host);

            TrackerClientException ex = await Assert.ThrowsAsync<TrackerClientException>(() => client.UpdateAsync(TrackerClientEvent.None, ClientEP));

            Assert.Equal("Tracker URI host is not allowed.", ex.Message);
        }

        [Fact]
        public async Task ProxyPathAllowsPublicNamesAndReachesTheProxy()
        {
            UdpTrackerClient client = CreateProxiedClient("example.com");

            //the host policy passes, so the failure comes from connecting to the (closed) SOCKS proxy instead
            Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => client.UpdateAsync(TrackerClientEvent.None, ClientEP));

            Assert.False(ex is TrackerClientException { Message: "Tracker URI host is not allowed." }, ex.ToString());
        }

        [Fact]
        public async Task DirectPathRejectsWhenAnyResolvedAddressIsNotAllowed()
        {
            //a public address first, followed by a loopback one
            Task<IPAddress[]> Resolver(string name) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Loopback });

            await Assert.ThrowsAsync<TrackerClientException>(() => UdpTrackerClient.ResolveTrackerEndPointAsync("tracker.example.org", 6969, Resolver));
        }

        [Fact]
        public async Task DirectPathRejectsWhenAPrivateAddressComesFirst()
        {
            Task<IPAddress[]> Resolver(string name) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.5"), IPAddress.Parse("93.184.216.34") });

            await Assert.ThrowsAsync<TrackerClientException>(() => UdpTrackerClient.ResolveTrackerEndPointAsync("tracker.example.org", 6969, Resolver));
        }

        [Fact]
        public async Task DirectPathAcceptsAllPublicAddresses()
        {
            Task<IPAddress[]> Resolver(string name) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Parse("8.8.8.8") });

            IPEndPoint ep = await UdpTrackerClient.ResolveTrackerEndPointAsync("tracker.example.org", 6969, Resolver);

            Assert.Equal(new IPEndPoint(IPAddress.Parse("93.184.216.34"), 6969), ep);
        }

        [Fact]
        public async Task DirectPathRejectsEmptyResolution()
        {
            Task<IPAddress[]> Resolver(string name) => Task.FromResult(Array.Empty<IPAddress>());

            await Assert.ThrowsAsync<TrackerClientException>(() => UdpTrackerClient.ResolveTrackerEndPointAsync("tracker.example.org", 6969, Resolver));
        }

        [Fact]
        public async Task DirectPathRejectsPrivateLiteralWithoutResolving()
        {
            Task<IPAddress[]> Resolver(string name) => throw new InvalidOperationException("must not resolve a literal");

            await Assert.ThrowsAsync<TrackerClientException>(() => UdpTrackerClient.ResolveTrackerEndPointAsync("127.0.0.1", 6969, Resolver));
        }
    }
}
