using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using TechnitiumLibrary.Net.BitTorrent;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Bep3BencodeTests
    {
        [Fact]
        public void IntegersRejectLeadingZerosAndANegativeZero()
        {
            Assert.Equal(0, Bencoding.Decode(Encoding.ASCII.GetBytes("i0e")).ValueInteger);
            Assert.Equal(3, Bencoding.Decode(Encoding.ASCII.GetBytes("i3e")).ValueInteger);
            Assert.Equal(-3, Bencoding.Decode(Encoding.ASCII.GetBytes("i-3e")).ValueInteger);
            Assert.Equal(long.MaxValue, Bencoding.Decode(Encoding.ASCII.GetBytes("i9223372036854775807e")).ValueInteger);
            Assert.Equal(long.MinValue, Bencoding.Decode(Encoding.ASCII.GetBytes("i-9223372036854775808e")).ValueInteger);
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i9223372036854775808e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i-9223372036854775809e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i03e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i-0e")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("i+1e")));
        }

        [Fact]
        public void ADictionaryTerminatorIsNotAValue()
        {
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("d1:aee")));
        }

        [Fact]
        public void DictionaryErrorsAreFormatExceptions()
        {
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("di1ei2ee")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("d1:ai1e1:ai2ee")));
        }

        [Fact]
        public void EncodeRejectsAnUnknownType()
        {
            Assert.Throws<InvalidOperationException>(() => new Bencoding((BencodingType)99, null).Encode(new MemoryStream()));
        }

        [Fact]
        public void StringLengthsAreDigits()
        {
            Assert.Equal("spam", Bencoding.Decode(Encoding.ASCII.GetBytes("4:spam")).ValueString);
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("4 :spam")));
        }

        [Fact]
        public void ConstructedStringAndIntegerRoundTrip()
        {
            Assert.Equal("spam", new Bencoding(BencodingType.String, "spam").ValueString);
            Assert.Equal(3, new Bencoding(BencodingType.Integer, 3).ValueInteger);

            using (MemoryStream encoded = new MemoryStream())
            {
                new Bencoding(BencodingType.Integer, long.MinValue).Encode(encoded);
                Assert.Equal(long.MinValue, Bencoding.Decode(encoded.ToArray()).ValueInteger);
            }
        }

        [Fact]
        public void NegativeIntegersEncodeWithAsciiMinusUnderNonInvariantCultures()
        {
            CultureInfo previous = CultureInfo.CurrentCulture;
            try
            {
                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("sv-SE");

                using (MemoryStream encoded = new MemoryStream())
                {
                    new Bencoding(BencodingType.Integer, -42L).Encode(encoded);
                    Assert.Equal("i-42e", Encoding.ASCII.GetString(encoded.ToArray()));
                    Assert.Equal(-42L, Bencoding.Decode(encoded.ToArray()).ValueInteger);
                }
            }
            finally
            {
                CultureInfo.CurrentCulture = previous;
            }
        }

        [Fact]
        public void NestingDepthAndOversizedStringsAreRejected()
        {
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes(new string('l', 65) + new string('e', 65))));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("999999999:")));
            Assert.Throws<EndOfStreamException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("4:sp")));
        }

        [Fact]
        public void ATruncatedNonSeekableStringFailsWithoutRequiringTheFullAllocation()
        {
            using (MemoryStream seekable = new MemoryStream(Encoding.ASCII.GetBytes("8:short")))
            using (NonSeekableStream stream = new NonSeekableStream(seekable))
            {
                Assert.Throws<EndOfStreamException>(() => Bencoding.Decode(stream));
            }
        }

        sealed class NonSeekableStream : Stream
        {
            readonly Stream _inner;

            public NonSeekableStream(Stream inner) { _inner = inner; }
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        [Fact]
        public void NestedEmptyDictionariesAreBoundedByTotalNodes()
        {
            Assert.Equal(100000, Bencoding.MaxTotalNodes);

            // A list of empty dictionaries stays under MaxCollectionItems while still creating
            // two nodes per entry (dictionary + terminator). MaxTotalNodes stops that amplification.
            StringBuilder encoded = new StringBuilder();
            encoded.Append('l');
            for (int i = 0; i < 60000; i++)
                encoded.Append("de");
            encoded.Append('e');

            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes(encoded.ToString())));
        }

        [Fact]
        public void ALongLengthPrefixIsRejectedBeforeTheBody()
        {
            byte[] encoded = new byte[10001];
            Array.Fill(encoded, (byte)'9');
            encoded[encoded.Length - 1] = (byte)':';

            using (CountingByteStream stream = new CountingByteStream(encoded))
            {
                Stopwatch stopwatch = Stopwatch.StartNew();
                Assert.Throws<FormatException>(() => Bencoding.Decode(stream));
                stopwatch.Stop();
                Assert.True(stream.BytesRead < 32, "Digit run was not rejected early. Bytes read: " + stream.BytesRead + ".");
                Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2));
            }

            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("00000004:spam")));
            Assert.Throws<FormatException>(() => Bencoding.Decode(Encoding.ASCII.GetBytes("01:a")));
            Assert.Equal("", Bencoding.Decode(Encoding.ASCII.GetBytes("0:")).ValueString);
        }

        [Fact]
        public void ListsAndDictionariesRejectTooManyItems()
        {
            Assert.Empty(Bencoding.Decode(Encoding.ASCII.GetBytes("le")).ValueList);

            List<Bencoding> list = Bencoding.Decode(Encoding.ASCII.GetBytes("li1ei2ee")).ValueList;
            Assert.Equal(1, list[0].ValueInteger);
            Assert.Equal(2, list[1].ValueInteger);
            Assert.Equal(2, Bencoding.Decode(Encoding.ASCII.GetBytes("li0ei0ee")).ValueList.Count);

            const int TooMany = 100001;
            using (MemoryStream tooManyItems = new MemoryStream())
            {
                tooManyItems.WriteByte((byte)'l');
                byte[] item = Encoding.ASCII.GetBytes("i0e");
                for (int i = 0; i < TooMany; i++)
                    tooManyItems.Write(item, 0, item.Length);
                tooManyItems.WriteByte((byte)'e');
                tooManyItems.Position = 0;
                Assert.Throws<FormatException>(() => Bencoding.Decode(tooManyItems));
            }

            Assert.Empty(Bencoding.Decode(Encoding.ASCII.GetBytes("de")).ValueDictionary);
            Assert.Equal(1, Bencoding.Decode(Encoding.ASCII.GetBytes("d1:ai1ee")).ValueDictionary["a"].ValueInteger);

            Dictionary<string, Bencoding> oneEntry = Bencoding.Decode(new byte[] { (byte)'d', (byte)'4', (byte)':', 0, 0, 0, 1, (byte)'i', (byte)'0', (byte)'e', (byte)'e' }).ValueDictionary;
            Assert.Equal(0, oneEntry[Encoding.Latin1.GetString(new byte[] { 0, 0, 0, 1 })].ValueInteger);

            using (MemoryStream tooManyEntries = new MemoryStream())
            {
                tooManyEntries.WriteByte((byte)'d');
                byte[] entry = new byte[] { (byte)'4', (byte)':', 0, 0, 0, 0, (byte)'i', (byte)'0', (byte)'e' };
                for (int i = 0; i < TooMany; i++)
                {
                    entry[2] = (byte)(i >> 24);
                    entry[3] = (byte)(i >> 16);
                    entry[4] = (byte)(i >> 8);
                    entry[5] = (byte)i;
                    tooManyEntries.Write(entry, 0, entry.Length);
                }

                tooManyEntries.WriteByte((byte)'e');
                tooManyEntries.Position = 0;
                Assert.Throws<FormatException>(() => Bencoding.Decode(tooManyEntries));
            }
        }

        sealed class CountingByteStream : Stream
        {
            readonly byte[] _data;
            int _offset;

            public CountingByteStream(byte[] data)
            {
                _data = data;
            }

            public int BytesRead
            {
                get { return _offset; }
            }

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                int value = ReadByte();
                if (value < 0)
                    return 0;

                buffer[offset] = (byte)value;
                return 1;
            }

            public override int ReadByte()
            {
                if (_offset >= _data.Length)
                    return -1;

                return _data[_offset++];
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }
    }
}
