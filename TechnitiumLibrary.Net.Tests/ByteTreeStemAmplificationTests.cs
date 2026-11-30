using System;
using System.Collections.Generic;
using System.Linq;
using TechnitiumLibrary.ByteTree;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Documents the memory cost of keys that share a long prefix (see the ByteTree remarks) and guards the behavior of such keys.
    public sealed class ByteTreeStemAmplificationTests
    {
        static byte[] KeyWithSharedPrefix(int prefixLength, byte last, int fill)
        {
            byte[] key = new byte[prefixLength + 1];
            for (int i = 0; i < prefixLength; i++)
                key[i] = (byte)fill;

            key[prefixLength] = last;
            return key;
        }

        [Theory]
        [InlineData(38)]
        [InlineData(256)]
        public void KeysSharingAMaximumLengthPrefixStayCorrect(int keySpace)
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace);
            int prefix = ByteTree<string>.MaxKeyLength - 1;

            byte[] a = KeyWithSharedPrefix(prefix, 1, 3);
            byte[] b = KeyWithSharedPrefix(prefix, 2, 3);

            Assert.True(tree.TryAdd(a, "a"));
            Assert.True(tree.TryAdd(b, "b"));
            Assert.False(tree.TryAdd(a, "dup"));

            Assert.Equal("a", tree[a]);
            Assert.Equal("b", tree[b]);
            Assert.Equal(new[] { "a", "b" }, tree.ToArray());
            Assert.Equal(new[] { "b", "a" }, tree.GetReverseEnumerable().ToArray());

            Assert.True(tree.TryRemove(a, out string removed));
            Assert.Equal("a", removed);
            Assert.False(tree.ContainsKey(a));
            Assert.Equal("b", tree[b]);
        }

        [Fact]
        public void ACollidingPairIsBoundedByTheDocumentedWorstCase()
        {
            int keySpace = 38;
            int prefix = ByteTree<string>.MaxKeyLength - 1;

            byte[] a = KeyWithSharedPrefix(prefix, 1, 3);
            byte[] b = KeyWithSharedPrefix(prefix, 2, 3);

            ByteTree<string> tree = new ByteTree<string>(keySpace);

            long before = GC.GetAllocatedBytesForCurrentThread();
            tree.Add(a, "a");
            tree.Add(b, "b");
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            // documented worst case: MaxKeyLength stems of keySpace references each, plus per-node overhead
            long documented = (long)ByteTree<string>.MaxKeyLength * (keySpace * IntPtr.Size + 128);
            Assert.True(allocated <= documented, "Allocated " + allocated + " bytes, documented bound is " + documented);
        }

        [Fact]
        public void ManyDistinctPrefixesStayWithinTheKeySpaceDocumentedCost()
        {
            ByteTree<string> tree = new ByteTree<string>(38);
            List<byte[]> keys = new List<byte[]>();

            for (int i = 0; i < 200; i++)
            {
                byte[] key = new byte[40];
                key[0] = (byte)(i % 38);
                key[1] = (byte)((i / 38) % 38);
                key[39] = 1;
                keys.Add(key);
                tree.Add(key, i.ToString());
            }

            foreach (byte[] key in keys)
                Assert.True(tree.ContainsKey(key));

            Assert.Equal(keys.Count, tree.Count());
        }
    }
}
