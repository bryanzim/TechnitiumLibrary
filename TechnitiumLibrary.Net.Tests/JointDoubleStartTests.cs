using System;
using System.IO;
using System.IO.Pipelines;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JointDoubleStartTests
    {
        [Fact]
        public void ASecondStartIsRejected()
        {
            System.IO.Pipelines.Pipe a = new System.IO.Pipelines.Pipe();
            System.IO.Pipelines.Pipe b = new System.IO.Pipelines.Pipe();

            using (Stream s1 = new DuplexPipeStream(a.Reader.AsStream(), b.Writer.AsStream()))
            using (Stream s2 = new DuplexPipeStream(b.Reader.AsStream(), a.Writer.AsStream()))
            using (Joint joint = new Joint(s1, s2))
            {
                joint.Start();

                Assert.Throws<InvalidOperationException>(() => joint.Start());
            }
        }

        [Fact]
        public void ASecondStartIsRejectedWithAnIdleTimeoutToo()
        {
            using (Joint joint = new Joint(new MemoryStream(), new MemoryStream(), TimeSpan.FromSeconds(30)))
            {
                joint.Start();

                Assert.Throws<InvalidOperationException>(() => joint.Start());
            }
        }

        [Fact]
        public async Task ARejectedSecondStartDoesNotDisturbTheRunningCopy()
        {
            MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 });
            MemoryStream destination = new MemoryStream();

            Joint joint = new Joint(new ReadThroughStream(source), new ReadThroughStream(destination));
            TaskCompletionSource disposed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            joint.Disposing += (s, e) => disposed.TrySetResult();

            joint.Start();
            Assert.Throws<InvalidOperationException>(() => joint.Start());

            //both directions finish exactly once, so the joint is disposed by its own copy accounting
            await disposed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        }

        sealed class DuplexPipeStream : Stream
        {
            readonly Stream _reader;
            readonly Stream _writer;

            public DuplexPipeStream(Stream reader, Stream writer)
            {
                _reader = reader;
                _writer = writer;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() => _writer.Flush();
            public override int Read(byte[] buffer, int offset, int count) => _reader.Read(buffer, offset, count);
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, System.Threading.CancellationToken cancellationToken = default) => _reader.ReadAsync(buffer, cancellationToken);
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => _writer.Write(buffer, offset, count);
            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, System.Threading.CancellationToken cancellationToken = default) => _writer.WriteAsync(buffer, cancellationToken);

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _reader.Dispose();
                    _writer.Dispose();
                }

                base.Dispose(disposing);
            }
        }

        // Reads from the wrapped stream and discards writes, so a joint of two of them finishes once the sources reach end of stream.
        sealed class ReadThroughStream : Stream
        {
            readonly Stream _inner;

            public ReadThroughStream(Stream inner)
            {
                _inner = inner;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, System.Threading.CancellationToken cancellationToken = default) => _inner.ReadAsync(buffer, cancellationToken);
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) { }
            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, System.Threading.CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        }
    }
}
