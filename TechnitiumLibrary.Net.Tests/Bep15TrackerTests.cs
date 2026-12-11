using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Bep15TrackerTests
    {
        [Fact]
        public void AnErrorActionKeepsTheTrackerMessage()
        {
            byte[] message = Encoding.UTF8.GetBytes("torrent not registered");
            byte[] packet = new byte[8 + message.Length];
            packet[3] = 3;
            message.CopyTo(packet, 8);

            TrackerClientException ex = Assert.Throws<TrackerClientException>(() => UdpTrackerClient.ThrowIfTrackerError(packet, packet.Length));

            Assert.Equal("torrent not registered", ex.Message);
        }

        [Fact]
        public void TrackerDatagramActionUsesTheFull32BitField()
        {
            byte[] transactionId = new byte[] { 1, 2, 3, 4 };
            byte[] announce = new byte[8];
            announce[3] = 1;
            Buffer.BlockCopy(transactionId, 0, announce, 4, 4);
            Assert.True(UdpTrackerClient.IsTrackerDatagram(announce, announce.Length, transactionId, 1));

            byte[] polluted = (byte[])announce.Clone();
            polluted[0] = 1; // high bytes of action must be zero for announce=1
            Assert.False(UdpTrackerClient.IsTrackerDatagram(polluted, polluted.Length, transactionId, 1));
        }

        [Fact]
        public void DictionaryPeersSkipHostNamesLoopbackAndBadPorts()
        {
            List<IPEndPoint> peers = new List<IPEndPoint>();

            Assert.False(HttpTrackerClient.TryAddPeer("tracker.example", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer(null, 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("8.8.8.8", 0, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("8.8.8.8", -1, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("8.8.8.8", 65536, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("0.0.0.0", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("127.0.0.1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("127.0.0.2", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("203.0.113.5", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:127.0.0.1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:127.0.0.2", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:0.0.0.0", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("2001:db8::5", 51413, peers));

            Assert.True(HttpTrackerClient.TryAddPeer("8.8.8.8", 1, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("1.1.1.1", 65535, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("2001:4860:4860::8888", 51413, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("::ffff:8.8.4.4", 6881, peers));

            Assert.Equal(4, peers.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("8.8.8.8"), 1), peers[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 65535), peers[1]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:4860:4860::8888"), 51413), peers[2]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("::ffff:8.8.4.4"), 6881), peers[3]);
        }

        [Fact]
        public void OneBadDictionaryPeerDoesNotDropTheRest()
        {
            List<Bencoding> peerList = new List<Bencoding>
            {
                new Bencoding(BencodingType.String, "not-a-dictionary"),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "port", new Bencoding(BencodingType.Integer, 6881) }
                }),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "ip", new Bencoding(BencodingType.String, "203.0.113.8") }
                }),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "ip", new Bencoding(BencodingType.String, 5) },
                    { "port", new Bencoding(BencodingType.Integer, 6881) }
                }),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "ip", new Bencoding(BencodingType.String, "router.example") },
                    { "port", new Bencoding(BencodingType.Integer, 6881) }
                }),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "ip", new Bencoding(BencodingType.String, "127.0.0.9") },
                    { "port", new Bencoding(BencodingType.Integer, 6881) }
                }),
                new Bencoding(BencodingType.Dictionary, new Dictionary<string, Bencoding>
                {
                    { "ip", new Bencoding(BencodingType.String, "8.8.8.8") },
                    { "port", new Bencoding(BencodingType.Integer, 6881) },
                    { "peer id", new Bencoding(BencodingType.String, "abcdefghijklmnopqrst") }
                })
            };

            List<IPEndPoint> peers = new List<IPEndPoint>();
            HttpTrackerClient.AddDictionaryPeers(peerList, peers);

            Assert.Single(peers);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("8.8.8.8"), 6881), peers[0]);
        }

        [Fact]
        public void CompactPeersSkipTheWholeLoopbackRange()
        {
            List<IPEndPoint> ipv4 = new List<IPEndPoint>();
            HttpTrackerClient.ParseCompactPeersIPv4(CompactIPv4(
                ("0.0.0.0", 6881),
                ("127.0.0.1", 6881),
                ("127.0.0.2", 6881),
                ("203.0.113.9", 6881),
                ("8.8.8.8", 0),
                ("8.8.8.8", 6881),
                ("1.1.1.1", 6882)), ipv4);

            Assert.Equal(2, ipv4.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("8.8.8.8"), 6881), ipv4[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 6882), ipv4[1]);

            List<IPEndPoint> ipv6 = new List<IPEndPoint>();
            HttpTrackerClient.ParseCompactPeersIPv6(CompactIPv6(
                ("::", 6881),
                ("::1", 6881),
                ("::ffff:127.0.0.1", 6881),
                ("::ffff:127.0.0.2", 6881),
                ("::ffff:0.0.0.0", 6881),
                ("2001:db8::10", 6881),
                ("::ffff:203.0.113.11", 6881),
                ("2001:4860:4860::8888", 6881),
                ("::ffff:8.8.4.4", 6881)), ipv6);

            Assert.Equal(2, ipv6.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:4860:4860::8888"), 6881), ipv6[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("::ffff:8.8.4.4"), 6881), ipv6[1]);

            HttpTrackerClient.ParseCompactPeersIPv4(null, ipv4);
            Assert.Equal(2, ipv4.Count);
        }

        static byte[] CompactIPv4(params (string ip, int port)[] peers)
        {
            byte[] data = new byte[peers.Length * 6];

            for (int i = 0; i < peers.Length; i++)
            {
                IPAddress.Parse(peers[i].ip).GetAddressBytes().CopyTo(data, i * 6);
                data[(i * 6) + 4] = (byte)(peers[i].port >> 8);
                data[(i * 6) + 5] = (byte)peers[i].port;
            }

            return data;
        }

        static byte[] CompactIPv6(params (string ip, int port)[] peers)
        {
            byte[] data = new byte[peers.Length * 18];

            for (int i = 0; i < peers.Length; i++)
            {
                IPAddress.Parse(peers[i].ip).GetAddressBytes().CopyTo(data, i * 18);
                data[(i * 18) + 16] = (byte)(peers[i].port >> 8);
                data[(i * 18) + 17] = (byte)peers[i].port;
            }

            return data;
        }

        [Fact]
        public void AnnouncePeersStayIpv4WhenTheLengthMatchesOneIpv6Peer()
        {
            byte[] response = AnnounceResponse(
                ("1.2.3.4", 6881),
                ("5.6.7.8", 6882),
                ("9.10.11.12", 6883));

            Assert.Equal(38, response.Length);

            List<IPEndPoint> misread = new List<IPEndPoint>();
            UdpTrackerClient.ParsePeersIPv6(response, response.Length, misread);
            // Misreading IPv4 peer bytes as IPv6 yields a non-global address that the peer policy discards.
            Assert.Empty(misread);

            List<IPEndPoint> peers = new List<IPEndPoint>();
            UdpTrackerClient.ParseAnnouncePeers(response, response.Length, peers);

            Assert.Equal(3, peers.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("1.2.3.4"), 6881), peers[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("5.6.7.8"), 6882), peers[1]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("9.10.11.12"), 6883), peers[2]);
        }

        [Fact]
        public void UdpPeersSkipLoopbackAndUnspecifiedAddresses()
        {
            byte[] ipv4 = AnnounceResponse(
                ("0.0.0.0", 6881),
                ("127.0.0.1", 6881),
                ("127.0.0.2", 6881),
                ("203.0.113.9", 6881),
                ("8.8.8.8", 6881));

            List<IPEndPoint> peers = new List<IPEndPoint>();
            UdpTrackerClient.ParsePeersIPv4(ipv4, ipv4.Length, peers);

            Assert.Single(peers);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("8.8.8.8"), 6881), peers[0]);

            byte[] ipv6 = new byte[20 + (18 * 6)];
            CopyIpv6Peer(ipv6, 0, "::", 6881);
            CopyIpv6Peer(ipv6, 1, "::1", 6881);
            CopyIpv6Peer(ipv6, 2, "::ffff:127.0.0.2", 6881);
            CopyIpv6Peer(ipv6, 3, "::ffff:0.0.0.0", 6881);
            CopyIpv6Peer(ipv6, 4, "2001:db8::10", 6881);
            CopyIpv6Peer(ipv6, 5, "2001:4860:4860::8888", 6881);

            List<IPEndPoint> ipv6Peers = new List<IPEndPoint>();
            UdpTrackerClient.ParsePeersIPv6(ipv6, ipv6.Length, ipv6Peers);

            Assert.Single(ipv6Peers);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:4860:4860::8888"), 6881), ipv6Peers[0]);
        }

        [Fact]
        public void AnnounceIntervalIsClampedToSaneRange()
        {
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, UdpTrackerClient.ClampInterval(0));
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, UdpTrackerClient.ClampInterval(-1));
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, UdpTrackerClient.ClampInterval(int.MinValue));
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, UdpTrackerClient.ClampInterval(1));
            Assert.Equal(1800, UdpTrackerClient.ClampInterval(1800));
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, TrackerClient.ClampInterval(long.MinValue));
            Assert.Equal(TrackerClient.MaxAnnounceIntervalSeconds, TrackerClient.ClampInterval((long)int.MaxValue + 1));
            Assert.Equal(TrackerClient.MaxAnnounceIntervalSeconds, TrackerClient.ClampInterval(long.MaxValue));
        }

        [Fact]
        public void HttpIntervalsClampAndIgnoreNonIntegers()
        {
            Bencoding response = Bencoding.Decode(Encoding.ASCII.GetBytes("d8:intervali3000000000e12:min intervali-4ee"));
            int interval = 0;
            int minInterval = 30;

            HttpTrackerClient.ApplyAnnounceIntervals(response.ValueDictionary, ref interval, ref minInterval);

            Assert.Equal(TrackerClient.MaxAnnounceIntervalSeconds, interval);
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, minInterval);

            interval = 7;
            minInterval = 9;
            HttpTrackerClient.ApplyAnnounceIntervals(new Dictionary<string, Bencoding>
            {
                { "interval", new Bencoding(BencodingType.String, "1800") },
                { "min interval", new Bencoding(BencodingType.Integer, 15L) }
            }, ref interval, ref minInterval);

            Assert.Equal(7, interval);
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, minInterval);

            HttpTrackerClient.ApplyAnnounceIntervals(null, ref interval, ref minInterval);
            Assert.Equal(7, interval);
            Assert.Equal(TrackerClient.MinAnnounceIntervalSeconds, minInterval);
        }

        [Fact]
        public void SwarmCountsAreClampedToANonNegativeInt()
        {
            Assert.Equal(0, TrackerClient.ClampTrackerCount(-1));
            Assert.Equal(0, TrackerClient.ClampTrackerCount(long.MinValue));
            Assert.Equal(4, TrackerClient.ClampTrackerCount(4));
            Assert.Equal(int.MaxValue, TrackerClient.ClampTrackerCount(int.MaxValue));
            Assert.Equal(int.MaxValue, TrackerClient.ClampTrackerCount((long)int.MaxValue + 1));
            Assert.Equal(int.MaxValue, TrackerClient.ClampTrackerCount(long.MaxValue));
        }

        [Fact]
        public void AnnounceBufferCoversNumWantAndStaysBounded()
        {
            Assert.Equal(1024, UdpTrackerClient.GetAnnounceResponseBufferSize(0));
            Assert.Equal(1024, UdpTrackerClient.GetAnnounceResponseBufferSize(-1));
            Assert.Equal(1024, UdpTrackerClient.GetAnnounceResponseBufferSize(50));
            Assert.Equal(20 + (6 * 200), UdpTrackerClient.GetAnnounceResponseBufferSize(200));
            Assert.True(UdpTrackerClient.GetAnnounceResponseBufferSize(200) >= 20 + (6 * 200));
            Assert.Equal(UdpTrackerClient.MaxAnnounceResponseBytes, UdpTrackerClient.GetAnnounceResponseBufferSize(100000));
            Assert.Equal(UdpTrackerClient.MaxAnnounceResponseBytes, UdpTrackerClient.GetAnnounceResponseBufferSize(int.MaxValue));
        }

        static byte[] AnnounceResponse(params (string ip, int port)[] peers)
        {
            byte[] body = CompactIPv4(peers);
            byte[] response = new byte[20 + body.Length];
            response[3] = 1;
            body.CopyTo(response, 20);
            return response;
        }

        static void CopyIpv6Peer(byte[] response, int index, string ip, int port)
        {
            int offset = 20 + (index * 18);
            IPAddress.Parse(ip).GetAddressBytes().CopyTo(response, offset);
            response[offset + 16] = (byte)(port >> 8);
            response[offset + 17] = (byte)port;
        }
    }
}
