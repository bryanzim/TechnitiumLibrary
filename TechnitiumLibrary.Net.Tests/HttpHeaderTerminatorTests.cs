using System;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Http;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpHeaderTerminatorTests
    {
        [Fact]
        public void FourCarriageReturnsDoNotCompleteTheHeaderBlock()
        {
            int state = 0;

            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.NotEqual(4, state);
        }

        [Fact]
        public async Task AHeaderBlockLargerThanTheCapIsRejected()
        {
            string request = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: " + new string('a', HttpHeaderBlock.MaxLength) + "\r\n\r\n";

            await Assert.ThrowsAsync<HttpRequestException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(Encoding.ASCII.GetBytes(request))));
        }

        [Fact]
        public async Task AResponseHeaderBlockLargerThanTheCapIsRejected()
        {
            string response = "HTTP/1.1 200 OK\r\nX-Pad: " + new string('a', HttpHeaderBlock.MaxLength) + "\r\n\r\n";

            await Assert.ThrowsAsync<HttpRequestException>(() => HttpResponse.ReadResponseAsync(new MemoryStream(Encoding.ASCII.GetBytes(response))));
        }

        [Fact]
        public async Task AHeaderBlockAtTheCapStillEndsOnCrlfCrlf()
        {
            string head = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ";
            string tail = "\r\n\r\n";
            int pad = HttpHeaderBlock.MaxLength - head.Length - tail.Length;
            string request = head + new string('b', pad) + tail;

            Assert.Equal(HttpHeaderBlock.MaxLength, Encoding.ASCII.GetByteCount(request));

            HttpRequest httpRequest = await HttpRequest.ReadRequestAsync(new MemoryStream(Encoding.ASCII.GetBytes(request)));

            Assert.Equal("example.com", httpRequest.Headers["Host"]);
        }

        [Fact]
        public async Task AStalledHeaderReadHonorsCancellation()
        {
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => HttpRequest.ReadRequestAsync(new IdleStream(), -1, timeout.Token));
            }
        }

        [Fact]
        public void ACrlfBlankLineCompletesTheHeaderBlock()
        {
            int state = 0;

            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.False(HttpHeaderBlock.Advance(ref state, 10));
            Assert.False(HttpHeaderBlock.Advance(ref state, 13));
            Assert.True(HttpHeaderBlock.Advance(ref state, 10));
        }

        [Fact]
        public async Task FourCarriageReturnsDoNotEndRequestHeaders()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\r\r\rhello");

            await Assert.ThrowsAsync<EndOfStreamException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(request)));
        }

        [Fact]
        public async Task FourLineFeedsDoNotEndRequestHeaders()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nContent-Length: 4\r\n\n\n\n\nping");

            await Assert.ThrowsAsync<EndOfStreamException>(() => HttpRequest.ReadRequestAsync(new MemoryStream(request)));
        }

        [Fact]
        public async Task FourCarriageReturnsDoNotEndResponseHeaders()
        {
            byte[] responseBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\r\r\rping");

            await Assert.ThrowsAsync<EndOfStreamException>(() => HttpResponse.ReadResponseAsync(new MemoryStream(responseBytes)));
        }

        [Fact]
        public async Task ASplitCrlfBlankLineStillEndsTheResponse()
        {
            byte[] responseBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nping");
            HttpResponse response = await HttpResponse.ReadResponseAsync(new ByteAtATimeStream(responseBytes));

            Assert.Equal(200, response.StatusCode);
            Assert.Equal("4", response.Headers["Content-Length"]);

            byte[] body = ReadExact(response.OutputStream, 4);
            Assert.Equal("ping", Encoding.ASCII.GetString(body));
        }

        [Fact]
        public async Task ACrlfBlankLineStillEndsTheRequest()
        {
            byte[] request = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello");
            HttpRequest httpRequest = await HttpRequest.ReadRequestAsync(new ByteAtATimeStream(request));

            Assert.Equal("example.com", httpRequest.Headers["Host"]);
            Assert.Equal("hello", Encoding.ASCII.GetString(ReadExact(httpRequest.InputStream, 5)));
        }

        static byte[] ReadExact(Stream stream, int count)
        {
            byte[] body = new byte[count];
            int read = 0;

            while (read < count)
            {
                int n = stream.Read(body, read, count - read);
                if (n < 1)
                    break;

                read += n;
            }

            Assert.Equal(count, read);
            return body;
        }

        sealed class ByteAtATimeStream : Stream
        {
            readonly byte[] _data;
            int _position;

            public ByteAtATimeStream(byte[] data)
            {
                _data = data;
            }

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { throw new System.NotSupportedException(); } }

            public override long Position
            {
                get { return _position; }
                set { throw new System.NotSupportedException(); }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if ((count < 1) || (_position >= _data.Length))
                    return 0;

                buffer[offset] = _data[_position++];
                return 1;
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if ((buffer.Length < 1) || (_position >= _data.Length))
                    return new ValueTask<int>(0);

                buffer.Span[0] = _data[_position++];
                return new ValueTask<int>(1);
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new System.NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new System.NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new System.NotSupportedException();
            }
        }

        sealed class IdleStream : Stream
        {
            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override long Length
            { get { throw new System.NotSupportedException(); } }

            public override long Position
            {
                get { return 0; }
                set { throw new System.NotSupportedException(); }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new System.NotSupportedException();
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                return new ValueTask<int>(WaitAsync(cancellationToken));
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                return WaitAsync(cancellationToken);
            }

            static async Task<int> WaitAsync(CancellationToken cancellationToken)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new System.NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new System.NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new System.NotSupportedException();
            }
        }
    }
}
