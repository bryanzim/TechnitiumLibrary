using System;
using System.Threading;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class PipeTests
    {
        [Fact]
        public void DisposingBothEndsTogetherDoesNotDeadlock()
        {
            for (int i = 0; i < 200; i++)
            {
                Pipe pipe = new Pipe();
                byte[] payload = new byte[] { (byte)i, 2, 3, 4 };
                pipe.Stream1.Write(payload, 0, payload.Length);

                using (Barrier start = new Barrier(2))
                {
                    Thread first = new Thread(() =>
                    {
                        start.SignalAndWait();
                        pipe.Stream1.Dispose();
                    });
                    Thread second = new Thread(() =>
                    {
                        start.SignalAndWait();
                        pipe.Stream2.Dispose();
                    });

                    first.IsBackground = true;
                    second.IsBackground = true;
                    first.Start();
                    second.Start();

                    Assert.True(first.Join(TimeSpan.FromSeconds(5)), "Disposing Stream1 deadlocked.");
                    Assert.True(second.Join(TimeSpan.FromSeconds(5)), "Disposing Stream2 deadlocked.");
                }

                byte[] actual = new byte[payload.Length];
                Assert.Equal(payload.Length, pipe.Stream2.Read(actual, 0, actual.Length));
                Assert.Equal(payload, actual);
                Assert.Equal(0, pipe.Stream2.Read(actual, 0, actual.Length));
            }
        }

        [Fact]
        public void BytesWrittenToOneEndAreReadFromTheOther()
        {
            Pipe pipe = new Pipe();
            byte[] payload = new byte[] { 1, 2, 3, 4 };

            pipe.Stream1.Write(payload, 0, payload.Length);

            byte[] actual = new byte[payload.Length];
            Assert.Equal(payload.Length, pipe.Stream2.Read(actual, 0, actual.Length));
            Assert.Equal(payload, actual);
        }

        [Fact]
        public void DisposeUnblocksAReaderWaitingForBytes()
        {
            Pipe pipe = new Pipe();
            int read = -1;
            Thread reader = new Thread(() =>
            {
                byte[] buffer = new byte[4];
                read = pipe.Stream2.Read(buffer, 0, buffer.Length);
            });

            reader.IsBackground = true;
            reader.Start();

            Assert.False(reader.Join(TimeSpan.FromMilliseconds(200)));
            pipe.Stream1.Dispose();

            Assert.True(reader.Join(TimeSpan.FromSeconds(2)));
            Assert.Equal(0, read);
        }

        [Fact]
        public void DisposeUnblocksAWriterWaitingForSpace()
        {
            Pipe pipe = new Pipe();
            byte[] chunk = new byte[64 * 1024];
            pipe.Stream1.Write(chunk, 0, chunk.Length);

            Exception error = null;
            Thread writer = new Thread(() =>
            {
                try
                {
                    pipe.Stream1.Write(chunk, 0, chunk.Length);
                }
                catch (Exception ex)
                {
                    error = ex;
                }
            });

            writer.IsBackground = true;
            writer.Start();

            Assert.False(writer.Join(TimeSpan.FromMilliseconds(200)));
            pipe.Stream2.Dispose();

            Assert.True(writer.Join(TimeSpan.FromSeconds(2)));
            Assert.IsType<ObjectDisposedException>(error);
        }
    }
}
