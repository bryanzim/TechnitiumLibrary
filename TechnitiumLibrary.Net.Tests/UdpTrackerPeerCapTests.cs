using System.Collections.Generic;
using System.Net;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpTrackerPeerCapTests
    {
        [Fact]
        public void ParsePeersIPv4StopsAtMaxPeers()
        {
            int peerCount = UdpTrackerClient.MaxPeers + 50;
            byte[] response = new byte[20 + (peerCount * 6)];
            for (int i = 0; i < peerCount; i++)
            {
                int offset = 20 + (i * 6);
                // Use public unicast addresses (not documentation/special-use) so peer policy keeps them.
                response[offset] = 1;
                response[offset + 1] = 1;
                response[offset + 2] = (byte)((i / 250) % 250);
                response[offset + 3] = (byte)(1 + (i % 250));
                response[offset + 4] = 0;
                response[offset + 5] = 80;
            }

            List<IPEndPoint> peers = new List<IPEndPoint>();
            UdpTrackerClient.ParsePeersIPv4(response, response.Length, peers);

            Assert.Equal(UdpTrackerClient.MaxPeers, peers.Count);
            Assert.Equal(HttpTrackerClient.MaxPeers, UdpTrackerClient.MaxPeers);
        }
    }
}
