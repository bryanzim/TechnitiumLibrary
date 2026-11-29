using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpResolveTests
    {
        [Fact]
        public void ResolvedAddressPrefersTheSocketFamily()
        {
            IPAddress ipv4 = IPAddress.Parse("203.0.113.5");
            IPAddress ipv6 = IPAddress.Parse("2001:db8::5");
            IPAddress[] both = new IPAddress[] { ipv6, ipv4 };

            Assert.True(EndPointExtensions.MatchesAddressFamily(ipv4, AddressFamily.InterNetwork));
            Assert.False(EndPointExtensions.MatchesAddressFamily(ipv6, AddressFamily.InterNetwork));
            Assert.False(EndPointExtensions.MatchesAddressFamily(null, AddressFamily.InterNetwork));
            Assert.True(EndPointExtensions.MatchesAddressFamily(ipv6, AddressFamily.InterNetworkV6));
            Assert.True(EndPointExtensions.MatchesAddressFamily(ipv4, AddressFamily.Unspecified));

            Assert.Equal(new IPEndPoint(ipv4, 6881), EndPointExtensions.SelectResolvedEndPoint(both, 6881, AddressFamily.InterNetwork));
            Assert.Equal(new IPEndPoint(ipv6, 6881), EndPointExtensions.SelectResolvedEndPoint(both, 6881, AddressFamily.InterNetworkV6));
            Assert.Equal(new IPEndPoint(ipv6, 9), EndPointExtensions.SelectResolvedEndPoint(both, 9, AddressFamily.Unspecified));

            SocketException mismatch = Assert.Throws<SocketException>(() => EndPointExtensions.SelectResolvedEndPoint(new IPAddress[] { ipv6 }, 1, AddressFamily.InterNetwork));
            Assert.Equal(SocketError.NetworkUnreachable, mismatch.SocketErrorCode);

            SocketException empty = Assert.Throws<SocketException>(() => EndPointExtensions.SelectResolvedEndPoint(new IPAddress[0], 1, AddressFamily.InterNetworkV6));
            Assert.Equal(SocketError.HostNotFound, empty.SocketErrorCode);

            SocketException missing = Assert.Throws<SocketException>(() => EndPointExtensions.SelectResolvedEndPoint(null, 1, AddressFamily.InterNetwork));
            Assert.Equal(SocketError.HostNotFound, missing.SocketErrorCode);
        }

        [Fact]
        public async Task IpDestinationsAreLeftUnchanged()
        {
            IPEndPoint endpoint = new IPEndPoint(IPAddress.Parse("203.0.113.8"), 53);

            Assert.Same(endpoint, await EndPointExtensions.ResolveUdpSendEndPointAsync(endpoint, AddressFamily.InterNetwork));
            Assert.Null(await EndPointExtensions.ResolveUdpSendEndPointAsync(null, AddressFamily.InterNetwork));
        }

        [Fact]
        public void DnsAndUnimplementedSendFailuresAreDroppedPerDatagram()
        {
            Assert.True(SocksProxyServer.IsDroppedUdpDatagram(new SocketException((int)SocketError.HostNotFound)));
            Assert.True(SocksProxyServer.IsDroppedUdpDatagram(new SocketException((int)SocketError.NetworkUnreachable)));
            Assert.True(SocksProxyServer.IsDroppedUdpDatagram(new NotImplementedException()));
            Assert.True(SocksProxyServer.IsMalformedUdpDatagram(new SocksProxyException("Incomplete SOCKS5 datagram was received.")));
            Assert.True(SocksProxyServer.IsMalformedUdpDatagram(new NotSupportedException("SocksAddressType not supported.")));
            Assert.True(SocksProxyServer.IsMalformedUdpDatagram(new FormatException()));
            Assert.True(SocksProxyServer.IsMalformedUdpDatagram(new ArgumentException("Address must be a domain name.")));
            Assert.True(SocksProxyServer.IsMalformedUdpDatagram(new DnsClientException("Invalid domain name.")));
            Assert.True(SocksProxyServer.IsDroppedUdpDatagram(new SocksProxyException("Incomplete SOCKS5 datagram was received.")));
            Assert.False(SocksProxyServer.IsMalformedUdpDatagram(new SocketException((int)SocketError.ConnectionReset)));
            Assert.False(SocksProxyServer.IsDroppedUdpDatagram(new ObjectDisposedException("socket")));
            Assert.False(SocksProxyServer.IsDroppedUdpDatagram(new OperationCanceledException()));
            Assert.False(SocksProxyServer.IsDroppedUdpDatagram(null));
            Assert.False(SocksProxyServer.IsMalformedUdpDatagram(null));
        }

        [Fact]
        public async Task UdpAssociateResolvesADomainAndSurvivesDnsFailure()
        {
            using (SocksProxyServer server = new SocksProxyServer(new IPEndPoint(IPAddress.Loopback, 0)))
            using (Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                IPEndPoint listenerEndPoint = (IPEndPoint)listener.LocalEndPoint;

                SocksProxy proxy = new SocksProxy(server.LocalEndPoint);
                using (SocksProxyUdpAssociateHandler associate = await proxy.UdpAssociateAsync())
                {
                    byte[] payload = new byte[] { 9, 8, 7, 6 };
                    byte[] buffer = new byte[16];

                    await associate.SendToAsync(payload, new DomainEndPoint("localhost", listenerEndPoint.Port));

                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                    {
                        SocketReceiveFromResult received = await listener.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                        Assert.Equal(payload.Length, received.ReceivedBytes);
                        Assert.Equal(payload, new ArraySegment<byte>(buffer, 0, received.ReceivedBytes).ToArray());
                    }

                    await associate.SendToAsync(payload, new DomainEndPoint("no-such-host.invalid", 9));
                    await associate.SendToAsync(new byte[] { 1 }, new IPEndPoint(listenerEndPoint.Address, listenerEndPoint.Port));

                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
                    {
                        SocketReceiveFromResult received = await listener.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                        Assert.Equal(1, received.ReceivedBytes);
                        Assert.Equal(1, buffer[0]);
                    }
                }
            }
        }
    }
}
