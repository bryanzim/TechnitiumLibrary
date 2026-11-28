using System.Collections.Generic;
using System.Net;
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
        public void DictionaryPeersSkipHostNamesLoopbackAndBadPorts()
        {
            List<IPEndPoint> peers = new List<IPEndPoint>();

            Assert.False(HttpTrackerClient.TryAddPeer("tracker.example", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer(null, 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("203.0.113.5", 0, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("203.0.113.5", -1, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("203.0.113.5", 65536, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("0.0.0.0", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("127.0.0.1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("127.0.0.2", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:127.0.0.1", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:127.0.0.2", 6881, peers));
            Assert.False(HttpTrackerClient.TryAddPeer("::ffff:0.0.0.0", 6881, peers));

            Assert.True(HttpTrackerClient.TryAddPeer("203.0.113.5", 1, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("203.0.113.6", 65535, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("2001:db8::5", 51413, peers));
            Assert.True(HttpTrackerClient.TryAddPeer("::ffff:203.0.113.7", 6881, peers));

            Assert.Equal(4, peers.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 1), peers[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("203.0.113.6"), 65535), peers[1]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:db8::5"), 51413), peers[2]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("::ffff:203.0.113.7"), 6881), peers[3]);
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
                    { "ip", new Bencoding(BencodingType.String, "198.51.100.10") },
                    { "port", new Bencoding(BencodingType.Integer, 6881) },
                    { "peer id", new Bencoding(BencodingType.String, "abcdefghijklmnopqrst") }
                })
            };

            List<IPEndPoint> peers = new List<IPEndPoint>();
            HttpTrackerClient.AddDictionaryPeers(peerList, peers);

            Assert.Single(peers);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("198.51.100.10"), 6881), peers[0]);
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
                ("198.51.100.4", 0)), ipv4);

            Assert.Equal(2, ipv4.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 6881), ipv4[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("198.51.100.4"), 0), ipv4[1]);

            List<IPEndPoint> ipv6 = new List<IPEndPoint>();
            HttpTrackerClient.ParseCompactPeersIPv6(CompactIPv6(
                ("::", 6881),
                ("::1", 6881),
                ("::ffff:127.0.0.1", 6881),
                ("::ffff:127.0.0.2", 6881),
                ("::ffff:0.0.0.0", 6881),
                ("2001:db8::10", 6881),
                ("::ffff:203.0.113.11", 6881)), ipv6);

            Assert.Equal(2, ipv6.Count);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:db8::10"), 6881), ipv6[0]);
            Assert.Equal(new IPEndPoint(IPAddress.Parse("::ffff:203.0.113.11"), 6881), ipv6[1]);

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
    }
}
