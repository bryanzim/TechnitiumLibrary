using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.UPnP;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpResponseLimitTests
    {
        [Fact]
        public void ResponsesAreCappedAtTwoMegabytes()
        {
            Assert.Equal(2 * 1024 * 1024, InternetGatewayDevice.MaxResponseLength);
            Assert.Equal(30000, InternetGatewayDevice.DiscoverOverallTimeoutMilliseconds);
            Assert.Equal(64, InternetGatewayDevice.MaxXmlDepth);
        }

        [Fact]
        public void AnOversizedResponseBodyIsRejected()
        {
            using (MemoryStream source = new MemoryStream(Encoding.ASCII.GetBytes(new string('a', 64))))
            using (MemoryStream destination = new MemoryStream())
            {
                Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.CopyResponseBody(source, destination, 32));
            }
        }

        [Fact]
        public void ABoundedResponseBodyIsCopied()
        {
            byte[] payload = Encoding.ASCII.GetBytes("upnp-ok");

            using (MemoryStream source = new MemoryStream(payload))
            using (MemoryStream destination = new MemoryStream())
            {
                InternetGatewayDevice.CopyResponseBody(source, destination, 1024);
                Assert.Equal(payload, destination.ToArray());
            }
        }

        [Fact]
        public void ResponseBodyReadsUseAThirtySecondTimeout()
        {
            Assert.Equal(30000, InternetGatewayDevice.ResponseBodyTimeoutMilliseconds);

            using (TimeoutProbeStream stream = new TimeoutProbeStream())
            {
                InternetGatewayDevice.ApplyReadTimeout(stream, InternetGatewayDevice.ResponseBodyTimeoutMilliseconds);
                Assert.Equal(InternetGatewayDevice.ResponseBodyTimeoutMilliseconds, stream.ReadTimeout);
            }
        }

        [Fact]
        public void ResponseBodyCopyTimesOutWhenTheStreamCannotSetReadTimeout()
        {
            using (HangStream source = new HangStream())
            using (MemoryStream destination = new MemoryStream())
            {
                Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.CopyResponseBody(source, destination, 1024, 50));
            }
        }

        [Fact]
        public void HttpClientBufferMatchesTheResponseCap()
        {
            using (HttpClient client = InternetGatewayDevice.CreateHttpClient())
            {
                Assert.Equal(InternetGatewayDevice.MaxResponseLength, client.MaxResponseContentBufferSize);
            }
        }

        [Fact]
        public void HeadersReadDoesNotConsumeTheBodyUntilCopied()
        {
            CountingContentHandler handler = new CountingContentHandler(Encoding.ASCII.GetBytes("upnp-body"));

            using (HttpClient client = InternetGatewayDevice.CreateHttpClient(handler))
            using (HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "http://upnp.test/"))
            {
                using (HttpResponseMessage response = client.Send(request, HttpCompletionOption.ResponseHeadersRead))
                {
                    Assert.Equal(0, handler.SerializeCount);

                    using (Stream stream = response.Content.ReadAsStream())
                    using (MemoryStream copy = new MemoryStream())
                    {
                        InternetGatewayDevice.CopyResponseBody(stream, copy, InternetGatewayDevice.MaxResponseLength);
                        Assert.Equal("upnp-body", Encoding.ASCII.GetString(copy.ToArray()));
                    }

                    Assert.Equal(1, handler.SerializeCount);
                }
            }
        }

        sealed class TimeoutProbeStream : Stream
        {
            int _readTimeout = -1;

            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override bool CanTimeout
            { get { return true; } }

            public override long Length
            { get { throw new NotSupportedException(); } }

            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override int ReadTimeout
            {
                get { return _readTimeout; }
                set { _readTimeout = value; }
            }

            public override void Flush()
            { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return 0;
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

        sealed class HangStream : Stream
        {
            public override bool CanRead
            { get { return true; } }

            public override bool CanSeek
            { get { return false; } }

            public override bool CanWrite
            { get { return false; } }

            public override bool CanTimeout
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
                throw new NotSupportedException("Sync read must not be used for hang streams.");
            }

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                return new ValueTask<int>(ReadAsync(Array.Empty<byte>(), 0, 0, cancellationToken));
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

        sealed class CountingContentHandler : HttpMessageHandler
        {
            readonly byte[] _body;

            public CountingContentHandler(byte[] body)
            {
                _body = body;
            }

            public int SerializeCount
            { get; private set; }

            protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                HttpResponseMessage response = new HttpResponseMessage(HttpStatusCode.OK);
                response.Content = new CountingContent(this, _body);
                return response;
            }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                return Task.FromResult(Send(request, cancellationToken));
            }

            sealed class CountingContent : HttpContent
            {
                readonly CountingContentHandler _handler;
                readonly byte[] _body;

                public CountingContent(CountingContentHandler handler, byte[] body)
                {
                    _handler = handler;
                    _body = body;
                }

                protected override void SerializeToStream(Stream stream, System.Net.TransportContext context, CancellationToken cancellationToken)
                {
                    _handler.SerializeCount++;
                    stream.Write(_body, 0, _body.Length);
                }

                protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext context)
                {
                    return SerializeToStreamAsync(stream, context, CancellationToken.None);
                }

                protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext context, CancellationToken cancellationToken)
                {
                    SerializeToStream(stream, context, cancellationToken);
                    return Task.CompletedTask;
                }

                protected override bool TryComputeLength(out long length)
                {
                    length = _body.Length;
                    return true;
                }
            }
        }
    }
}
