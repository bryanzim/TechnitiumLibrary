using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TrackerClientAddressPrivacyTests
    {
        static readonly IPEndPoint PublicEP = new IPEndPoint(IPAddress.Parse("8.8.8.8"), 6881);
        static readonly IPEndPoint PublicV6EP = new IPEndPoint(IPAddress.Parse("2606:4700:4700::1111"), 6881);

        [Fact]
        public void HttpAnnounceCarriesTheClientAddressOnADirectConnection()
        {
            Assert.Equal("&ip=8.8.8.8", HttpTrackerClient.GetClientAddressQuery(PublicEP, useProxy: false));
            Assert.Equal("&ipv6=2606:4700:4700::1111", HttpTrackerClient.GetClientAddressQuery(PublicV6EP, useProxy: false));
        }

        [Fact]
        public void HttpAnnounceOmitsTheClientAddressBehindAProxy()
        {
            Assert.Equal(string.Empty, HttpTrackerClient.GetClientAddressQuery(PublicEP, useProxy: true));
            Assert.Equal(string.Empty, HttpTrackerClient.GetClientAddressQuery(PublicV6EP, useProxy: true));
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("127.0.0.1")]
        [InlineData("::")]
        [InlineData("::1")]
        public void HttpAnnounceOmitsUnspecifiedAndLoopbackAddresses(string address)
        {
            Assert.Equal(string.Empty, HttpTrackerClient.GetClientAddressQuery(new IPEndPoint(IPAddress.Parse(address), 6881), useProxy: false));
        }

        [Theory]
        [InlineData("10.1.2.3")]
        [InlineData("172.16.5.5")]
        [InlineData("192.168.1.77")]
        [InlineData("169.254.10.10")]
        [InlineData("100.64.0.9")]
        [InlineData("fd00::20")]
        [InlineData("fe80::20")]
        public void HttpAnnounceOmitsPrivateLanAddresses(string address)
        {
            Assert.Equal(string.Empty, HttpTrackerClient.GetClientAddressQuery(new IPEndPoint(IPAddress.Parse(address), 6881), useProxy: false));
        }

        [Theory]
        [InlineData("10.1.2.3")]
        [InlineData("172.16.5.5")]
        [InlineData("192.168.1.77")]
        [InlineData("169.254.10.10")]
        [InlineData("100.64.0.9")]
        public void UdpAnnounceLeavesTheClientAddressZeroForPrivateLanAddresses(string address)
        {
            byte[] request = new byte[98];

            UdpTrackerClient.WriteClientAddress(request, new IPEndPoint(IPAddress.Parse(address), 6881), useProxy: false);

            Assert.Equal(new byte[] { 0, 0, 0, 0 }, request[84..88]);
        }

        [Fact]
        public void UdpAnnounceCarriesTheClientAddressOnADirectConnection()
        {
            byte[] request = new byte[98];

            UdpTrackerClient.WriteClientAddress(request, PublicEP, useProxy: false);

            Assert.Equal(new byte[] { 8, 8, 8, 8 }, request[84..88]);
        }

        [Fact]
        public void UdpAnnounceLeavesTheClientAddressZeroBehindAProxy()
        {
            byte[] request = new byte[98];

            UdpTrackerClient.WriteClientAddress(request, PublicEP, useProxy: true);

            Assert.Equal(new byte[] { 0, 0, 0, 0 }, request[84..88]);
        }

        [Theory]
        [InlineData("0.0.0.0")]
        [InlineData("127.0.0.1")]
        [InlineData("2606:4700:4700::1111")]
        public void UdpAnnounceLeavesTheClientAddressZeroForUnspecifiedLoopbackAndIPv6(string address)
        {
            byte[] request = new byte[98];

            UdpTrackerClient.WriteClientAddress(request, new IPEndPoint(IPAddress.Parse(address), 6881), useProxy: false);

            Assert.Equal(new byte[] { 0, 0, 0, 0 }, request[84..88]);
        }

        [Fact]
        public async Task UdpTrackerSocketSurvivesAnIcmpPortUnreachable()
        {
            using (Socket probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                IPEndPoint closedEP = (IPEndPoint)probe.LocalEndPoint;
                probe.Close();

                using (Socket socket = UdpTrackerClient.CreateTrackerSocket(AddressFamily.InterNetwork))
                {
                    socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                    await socket.SendToAsync(new byte[] { 1, 2, 3 }, SocketFlags.None, closedEP);
                    await Task.Delay(300);

                    //with SIO_UDP_CONNRESET on, the ICMP error must not surface on receive; the receive just waits and times out
                    SocketException reset = null;
                    try
                    {
                        await socket.ReceiveFromAsync(new byte[64], SocketFlags.None, new IPEndPoint(IPAddress.Any, 0)).WaitAsync(TimeSpan.FromMilliseconds(700));
                    }
                    catch (TimeoutException)
                    { }
                    catch (SocketException ex)
                    {
                        reset = ex;
                    }

                    Assert.True(reset is null, "Receive failed with " + reset?.SocketErrorCode);
                }
            }
        }
    }
}
