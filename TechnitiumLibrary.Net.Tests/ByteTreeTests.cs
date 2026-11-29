using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.ByteTree;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ByteTreeTests
    {
        [Fact]
        public void ReverseEnumerationPassesAnEmptyStem()
        {
            ByteTree<string> tree = new ByteTree<string>();
            tree.Add(new byte[] { 2 }, "gone");
            tree.Add(new byte[] { 2, 1 }, "child");
            Assert.True(tree.TryRemove(new byte[] { 2 }, out _));
            Assert.True(tree.TryRemove(new byte[] { 2, 1 }, out _));
            tree.Add(new byte[] { 1 }, "left");
            tree.Add(new byte[] { 9 }, "right");

            Assert.Equal(new string[] { "left", "right" }, Values(tree));
            Assert.Equal(new string[] { "right", "left" }, Values(tree.GetReverseEnumerable()));

            Assert.True(tree.TryRemove(new byte[] { 1 }, out _));
            Assert.True(tree.TryRemove(new byte[] { 9 }, out _));
            Assert.True(tree.IsEmpty);
        }

        [Fact]
        public void KeysLongerThanTheMaximumAreRejected()
        {
            Assert.Equal(256, ByteTree<string>.MaxKeyLength);

            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[ByteTree<string>.MaxKeyLength + 1];

            Assert.Throws<ArgumentOutOfRangeException>(() => tree.Add(key, "too-long"));
        }

        [Fact]
        public void OutOfRangeKeyBytesAreRejectedOnMutatingOperations()
        {
            ByteTree<string> tree = new ByteTree<string>(keySpace: 38);
            byte[] bad = new byte[] { 40 };

            Assert.Throws<ArgumentException>(() => tree.Add(bad, "x"));
            Assert.False(tree.TryAdd(bad, "x"));
            Assert.False(tree.TryRemove(bad, out _));
        }

        [Fact]
        public void AddOrUpdateInsertsThenUpdates()
        {
            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[] { 1, 2 };

            Assert.Equal("one", tree.AddOrUpdate(key, "one", (k, value) => value + "-x"));
            Assert.Equal("one-x", tree.AddOrUpdate(key, "one", (k, value) => value + "-x"));
            Assert.Equal("one-x", tree[key]);
        }

        [Fact]
        public void AddOrUpdateRetriesWhenTheStoredValueChanges()
        {
            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[] { 7 };
            const int calls = 200;

            Parallel.For(0, calls, _ =>
            {
                tree.AddOrUpdate(
                    key,
                    k => "1",
                    (k, existing) =>
                    {
                        int current = int.Parse(existing);
                        return (current + 1).ToString();
                    });
            });

            Assert.Equal(calls.ToString(), tree[key]);
        }

        [Fact]
        public void NodeValuePublishesUpdatesWithAVolatileRead()
        {
            Type nodeValueType = null;
            Type type = typeof(ByteTree<string>);

            while ((type != null) && (nodeValueType == null))
            {
                nodeValueType = type.GetNestedType("NodeValue", BindingFlags.Public | BindingFlags.NonPublic);
                type = type.BaseType;
            }

            Assert.NotNull(nodeValueType);

            FieldInfo field = nodeValueType.GetField("_value", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(field);
            Assert.Contains(typeof(IsVolatile), field.GetRequiredCustomModifiers());
        }

        [Fact]
        public void AReaderSeesANodeValuePublishedByAnotherThread()
        {
            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[] { 4 };
            tree.Add(key, "before");

            using (ManualResetEventSlim started = new ManualResetEventSlim(false))
            {
                string observed = null;
                Thread reader = new Thread(() =>
                {
                    started.Set();

                    while (true)
                    {
                        string value;
                        if (tree.TryGet(key, out value) && (value == "after"))
                        {
                            observed = value;
                            return;
                        }
                    }
                });

                reader.IsBackground = true;
                reader.Start();
                Assert.True(started.Wait(TimeSpan.FromSeconds(2)));
                Assert.True(tree.TryUpdate(key, "after", "before"));
                Assert.True(reader.Join(TimeSpan.FromSeconds(2)));
                Assert.Equal("after", observed);
            }
        }

        [Fact]
        public void TryUpdateReturnsFalseWhenTheKeyWasRemoved()
        {
            ByteTree<string> tree = new ByteTree<string>();
            byte[] key = new byte[] { 1, 2 };
            string before = "before";
            tree.Add(key, before);

            Assert.True(tree.TryRemove(key, out string removed));
            Assert.Equal(before, removed);
            Assert.False(tree.TryUpdate(key, "after", before));
            Assert.False(tree.ContainsKey(key));
        }

        [Fact]
        public void TryUpdateReturnsFalseWhenTheNodeIsRemovedAfterTheExchange()
        {
            DetachingByteTree tree = new DetachingByteTree();
            byte[] key = new byte[] { 5 };
            string before = "before";
            tree.Add(key, before);
            tree.DetachOnNextVerification();

            Assert.False(tree.TryUpdate(key, "after", before));
            Assert.False(tree.TryGet(key, out _));
        }

        [Fact]
        public void AddOrUpdateRetriesWhenTheUpdatedNodeIsRemoved()
        {
            DetachingByteTree tree = new DetachingByteTree();
            byte[] key = new byte[] { 3 };
            tree.Add(key, "old");
            tree.DetachOnNextVerification();

            string value = tree.AddOrUpdate(key, "added", (k, existing) => "updated");

            Assert.Equal("added", value);
            Assert.Equal("added", tree[key]);
        }

        sealed class DetachingByteTree : ByteTree<string>
        {
            bool _detachOnVerify;

            public void DetachOnNextVerification()
            {
                _detachOnVerify = true;
            }

            protected override bool IsNodeValueInstalled(byte[] bKey, NodeValue nodeValue)
            {
                if (_detachOnVerify)
                {
                    _detachOnVerify = false;
                    _root.RemoveNodeValue(bKey, out _);
                }

                return base.IsNodeValueInstalled(bKey, nodeValue);
            }
        }

        static string[] Values(IEnumerable<string> values)
        {
            List<string> list = new List<string>();

            foreach (string value in values)
                list.Add(value);

            return list.ToArray();
        }
    }
}
