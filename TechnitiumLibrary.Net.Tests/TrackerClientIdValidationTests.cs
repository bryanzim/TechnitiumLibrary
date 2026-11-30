using System;
using System.IO;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TrackerClientIdValidationTests
    {
        static TrackerClientID CreateId(int numWant = 50)
        {
            return new TrackerClientID(new byte[20], new byte[4], "ua", "gzip", numWant, true, false);
        }

        static byte[] Serialize(Action<BinaryWriter> body)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                BinaryWriter w = new BinaryWriter(ms);
                body(w);
                w.Flush();
                return ms.ToArray();
            }
        }

        static void WriteHeader(BinaryWriter w)
        {
            w.Write(new byte[] { (byte)'I', (byte)'D' });
            w.Write((byte)1);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(19)]
        [InlineData(21)]
        public void ConstructorRejectsAPeerIdThatIsNot20Bytes(int length)
        {
            Assert.Throws<ArgumentException>(() => new TrackerClientID(new byte[length], new byte[4], "ua", "gzip", 50, true, false));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(3)]
        [InlineData(5)]
        public void ConstructorRejectsAClientKeyThatIsNot4Bytes(int length)
        {
            Assert.Throws<ArgumentException>(() => new TrackerClientID(new byte[20], new byte[length], "ua", "gzip", 50, true, false));
        }

        [Fact]
        public void ConstructorRejectsNullPeerIdAndClientKey()
        {
            Assert.Throws<ArgumentNullException>(() => new TrackerClientID(null, new byte[4], "ua", "gzip", 50, true, false));
            Assert.Throws<ArgumentNullException>(() => new TrackerClientID(new byte[20], null, "ua", "gzip", 50, true, false));
        }

        [Fact]
        public void ConstructorCopiesThePeerIdAndClientKey()
        {
            byte[] peerId = new byte[20];
            byte[] key = new byte[4];

            TrackerClientID id = new TrackerClientID(peerId, key, "ua", "gzip", 50, true, false);
            peerId[0] = 9;
            key[0] = 9;

            Assert.Equal(0, id.PeerID[0]);
            Assert.Equal(0, id.ClientKey[0]);
        }

        [Theory]
        [InlineData(-5, 0)]
        [InlineData(0, 0)]
        [InlineData(50, 50)]
        [InlineData(TrackerClientID.MaxNumWant, TrackerClientID.MaxNumWant)]
        [InlineData(TrackerClientID.MaxNumWant + 1, TrackerClientID.MaxNumWant)]
        [InlineData(int.MaxValue, TrackerClientID.MaxNumWant)]
        public void NumWantIsClamped(int requested, int expected)
        {
            Assert.Equal(expected, CreateId(requested).NumWant);
        }

        [Fact]
        public void RoundTripPreservesAValidId()
        {
            TrackerClientID id = TrackerClientID.CreateDefaultID();

            using (MemoryStream ms = new MemoryStream())
            {
                id.WriteTo(ms);
                ms.Position = 0;

                TrackerClientID read = new TrackerClientID(ms);

                Assert.Equal(id.PeerID, read.PeerID);
                Assert.Equal(id.ClientKey, read.ClientKey);
                Assert.Equal(id.HttpUserAgent, read.HttpUserAgent);
                Assert.Equal(id.NumWant, read.NumWant);
            }
        }

        [Fact]
        public void DeserializeRejectsATruncatedPeerId()
        {
            byte[] data = Serialize(w =>
            {
                WriteHeader(w);
                w.Write(new byte[10]);
            });

            Assert.Throws<EndOfStreamException>(() => new TrackerClientID(new MemoryStream(data)));
        }

        [Fact]
        public void DeserializeRejectsATruncatedClientKey()
        {
            byte[] data = Serialize(w =>
            {
                WriteHeader(w);
                w.Write(new byte[20]);
                w.Write(new byte[2]);
            });

            Assert.Throws<EndOfStreamException>(() => new TrackerClientID(new MemoryStream(data)));
        }

        [Fact]
        public void DeserializeRejectsATruncatedHeader()
        {
            Assert.Throws<EndOfStreamException>(() => new TrackerClientID(new MemoryStream(new byte[] { (byte)'I' })));
        }

        [Fact]
        public void DeserializeRejectsAWrongMagic()
        {
            Assert.Throws<InvalidDataException>(() => new TrackerClientID(new MemoryStream(new byte[] { (byte)'X', (byte)'Y', 1 })));
        }

        [Theory]
        [InlineData(int.MaxValue, TrackerClientID.MaxNumWant)]
        [InlineData(int.MinValue, 0)]
        public void DeserializeClampsNumWant(int stored, int expected)
        {
            byte[] data = Serialize(w =>
            {
                WriteHeader(w);
                w.Write(new byte[20]);
                w.Write(new byte[4]);
                w.Write("ua");
                w.Write("gzip");
                w.Write(stored);
                w.Write(true);
                w.Write(false);
            });

            TrackerClientID id = new TrackerClientID(new MemoryStream(data));

            Assert.Equal(expected, id.NumWant);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(19)]
        [InlineData(21)]
        public void TrackerClientRejectsAnInfoHashThatIsNot20Bytes(int length)
        {
            Assert.Throws<ArgumentException>(() => new HttpTrackerClient(new Uri("http://tracker.example/announce"), new byte[length], CreateId()));
            Assert.Throws<ArgumentException>(() => new UdpTrackerClient(new Uri("udp://tracker.example:6969/announce"), new byte[length], CreateId()));
        }

        [Fact]
        public void TrackerClientRejectsNullArguments()
        {
            Assert.Throws<ArgumentNullException>(() => new HttpTrackerClient(null, new byte[20], CreateId()));
            Assert.Throws<ArgumentNullException>(() => new HttpTrackerClient(new Uri("http://tracker.example/announce"), null, CreateId()));
            Assert.Throws<ArgumentNullException>(() => new HttpTrackerClient(new Uri("http://tracker.example/announce"), new byte[20], null));
        }

        [Fact]
        public void TrackerClientAcceptsValidLengths()
        {
            using (TrackerClient client = new HttpTrackerClient(new Uri("http://tracker.example/announce"), new byte[20], CreateId()))
            {
                Assert.NotNull(client.ClientID);
            }
        }
    }
}
