using System.Collections.Generic;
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

        static string[] Values(IEnumerable<string> values)
        {
            List<string> list = new List<string>();

            foreach (string value in values)
                list.Add(value);

            return list.ToArray();
        }
    }
}
