using System;
using TechnitiumLibrary.ByteTree;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ByteTreeKeySpaceTests
    {
        static readonly byte[] OutOfSpaceKey = new byte[] { 1, 40 };

        [Fact]
        public void AddOrUpdateRejectsAKeyOutsideTheKeySpaceWithArgumentException()
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace: 38);
            bool factoryCalled = false;

            Assert.Throws<ArgumentException>(() => tree.AddOrUpdate(OutOfSpaceKey, k => { factoryCalled = true; return "x"; }, (k, v) => v));
            Assert.Throws<ArgumentException>(() => tree.AddOrUpdate(OutOfSpaceKey, "x", (k, v) => v));
            Assert.Throws<ArgumentException>(() => tree[OutOfSpaceKey] = "x");

            Assert.False(factoryCalled);
            Assert.True(tree.IsEmpty);
        }

        [Fact]
        public void GetOrAddRejectsAKeyOutsideTheKeySpaceWithArgumentException()
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace: 38);
            bool factoryCalled = false;

            Assert.Throws<ArgumentException>(() => tree.GetOrAdd(OutOfSpaceKey, k => { factoryCalled = true; return "x"; }));
            Assert.Throws<ArgumentException>(() => tree.GetOrAdd(OutOfSpaceKey, "x"));

            Assert.False(factoryCalled);
            Assert.True(tree.IsEmpty);
        }

        [Fact]
        public void TryAddReturnsFalseForKeysOutsideTheKeySpaceOrLongerThanTheMaximum()
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace: 38);

            Assert.False(tree.TryAdd(OutOfSpaceKey, "x"));
            Assert.False(tree.TryAdd(new byte[ByteTree<string>.MaxKeyLength + 1], "long"));
            Assert.True(tree.IsEmpty);

            Assert.True(tree.TryAdd(new byte[ByteTree<string>.MaxKeyLength], "max"));
        }

        [Fact]
        public void InSpaceKeysStillWorkForAllMutatingOperations()
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace: 38);
            byte[] key = new byte[] { 1, 37 };

            Assert.Equal("a", tree.GetOrAdd(key, "a"));
            Assert.Equal("a", tree.GetOrAdd(key, "b"));
            Assert.Equal("a-u", tree.AddOrUpdate(key, "x", (k, v) => v + "-u"));
            Assert.False(tree.TryAdd(key, "dup"));
        }

        [Fact]
        public void LongKeysStillThrowOnThrowingOperations()
        {
            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[ByteTree<string>.MaxKeyLength + 1];

            Assert.Throws<ArgumentOutOfRangeException>(() => tree.AddOrUpdate(key, "x", (k, v) => v));
            Assert.Throws<ArgumentOutOfRangeException>(() => tree.GetOrAdd(key, "x"));
        }
    }
}
