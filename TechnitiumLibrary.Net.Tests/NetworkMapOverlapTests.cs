using System;
using System.Diagnostics;
using System.Net.Sockets;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class NetworkMapOverlapTests
    {
        [Fact]
        public void OverlappingRangesAreRejected()
        {
            NetworkMap<string> map = new NetworkMap<string>(AddressFamily.InterNetwork);
            map.Add("203.0.113.0/25", "a");

            Assert.Throws<ArgumentException>(() => map.Add("203.0.113.64/26", "b"));
        }

        [Fact]
        public void DisjointRangesAreAccepted()
        {
            NetworkMap<string> map = new NetworkMap<string>(AddressFamily.InterNetwork);
            map.Add("203.0.113.0/25", "a");
            map.Add("203.0.113.128/25", "b");

            Assert.True(map.TryGetValue("203.0.113.1", out string? left));
            Assert.Equal("a", left);
            Assert.True(map.TryGetValue("203.0.113.200", out string? right));
            Assert.Equal("b", right);
        }

        [Fact]
        public void AddingManyDisjointRangesStaysNearLinear()
        {
            NetworkMap<int> map = new NetworkMap<int>(AddressFamily.InterNetwork, 4096);

            Stopwatch stopwatch = Stopwatch.StartNew();
            for (int i = 0; i < 512; i++)
            {
                // 10.0.x.0/24 for x = 0..511 across 10.0 and 10.1
                int second = i / 256;
                int third = i % 256;
                map.Add("10." + second + "." + third + ".0/24", i);
            }
            stopwatch.Stop();

            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2), "Overlap indexing regressed to quadratic. Elapsed: " + stopwatch.Elapsed);
            Assert.True(map.TryGetValue("10.1.255.8", out int value));
            Assert.Equal(511, value);
        }
    }
}
