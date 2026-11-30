using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxySharedIdleTests
    {
        // Yields each chunk after its delay, then end of stream; honours cancellation like a socket-backed stream.
        sealed class TricklingStream : Stream
        {
            readonly (int DelayMs, byte[] Data)[] _chunks;
            int _index;
            readonly bool _stallAtEnd;

            public TricklingStream(bool stallAtEnd, params (int DelayMs, byte[] Data)[] chunks)
            {
                _chunks = chunks;
                _stallAtEnd = stallAtEnd;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                if (_index >= _chunks.Length)
                {
                    if (_stallAtEnd)
                        await Task.Delay(Timeout.Infinite, cancellationToken);

                    return 0;
                }

                (int delayMs, byte[] data) = _chunks[_index++];
                await Task.Delay(delayMs, cancellationToken);

                Array.Copy(data, 0, buffer, offset, data.Length);
                return data.Length;
            }
        }

        [Fact]
        public async Task SlowButSteadyUploadOutlivesTheIdlePeriod()
        {
            // Four chunks 200 ms apart (about 800 ms total) with a 500 ms idle period: no single gap is idle, so the upload must finish.
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromMilliseconds(500));
            using MemoryStream destination = new MemoryStream();

            TricklingStream source = new TricklingStream(false,
                (200, new byte[] { 1 }), (200, new byte[] { 2 }), (200, new byte[] { 3 }), (200, new byte[] { 4 }));

            await HttpProxyServer.CopyBodyWithWatchdogAsync(source, destination, watchdog);

            Assert.Equal(new byte[] { 1, 2, 3, 4 }, destination.ToArray());
            Assert.False(watchdog.IsIdle);
        }

        [Fact]
        public async Task StalledUploadFailsWithTimeoutOnceTheWatchdogFires()
        {
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromMilliseconds(300));
            using MemoryStream destination = new MemoryStream();

            TricklingStream source = new TricklingStream(true, (10, new byte[] { 9 }));

            await Assert.ThrowsAsync<TimeoutException>(() => HttpProxyServer.CopyBodyWithWatchdogAsync(source, destination, watchdog));
            Assert.Equal(new byte[] { 9 }, destination.ToArray());
        }

        [Fact]
        public async Task TrafficTouchingTheSharedWatchdogKeepsAStalledUploadAliveUntilItStops()
        {
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromMilliseconds(400));
            using MemoryStream destination = new MemoryStream();

            TricklingStream source = new TricklingStream(true);
            Task upload = HttpProxyServer.CopyBodyWithWatchdogAsync(source, destination, watchdog);

            //origin-to-client traffic touches the shared watchdog every 150 ms for about 1.2 s: the stalled request body must not be cut off
            for (int i = 0; i < 8; i++)
            {
                await Task.Delay(150);
                watchdog.Touch();
                Assert.False(upload.IsCompleted);
            }

            //once the download direction also goes quiet the shared watchdog fires and the upload fails
            await Assert.ThrowsAsync<TimeoutException>(() => upload);
        }

        [Fact]
        public async Task UploadBytesTouchTheSharedWatchdogSoTheOriginDirectionStaysAlive()
        {
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromMilliseconds(500));
            using MemoryStream destination = new MemoryStream();

            TricklingStream source = new TricklingStream(false,
                (250, new byte[] { 1 }), (250, new byte[] { 2 }), (250, new byte[] { 3 }), (250, new byte[] { 4 }));

            Task upload = HttpProxyServer.CopyBodyWithWatchdogAsync(source, destination, watchdog);

            //the other direction is silent; the watchdog (the one the origin copy also reads) must stay un-fired while the upload moves bytes
            while (!upload.IsCompleted)
            {
                Assert.False(watchdog.IsIdle);
                await Task.Delay(50);
            }

            await upload;
            Assert.Equal(4, destination.Length);
        }

        [Fact]
        public async Task ChunkedBodiesAreFramedAndTerminated()
        {
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.FromSeconds(5));
            using MemoryStream destination = new MemoryStream();

            TricklingStream source = new TricklingStream(false, (0, Encoding.ASCII.GetBytes("hello")), (0, Encoding.ASCII.GetBytes("0123456789abcdef")));

            await HttpProxyServer.CopyBodyWithWatchdogAsync(source, destination, watchdog, chunked: true);

            Assert.Equal("5\r\nhello\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n", Encoding.ASCII.GetString(destination.ToArray()));
        }
    }
}
