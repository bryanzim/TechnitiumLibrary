using System;
using System.Collections.Generic;
using TechnitiumLibrary;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ShuffleUniformityTests
    {
        [Fact]
        public void ShuffleUsesAUniformIndexWindow()
        {
            int[] counts = new int[3];

            for (int i = 0; i < 3000; i++)
            {
                List<int> values = new List<int> { 0, 1, 2 };
                values.Shuffle();
                counts[values[0]]++;
            }

            foreach (int count in counts)
                Assert.InRange(count, 700, 1300);
        }
    }
}
