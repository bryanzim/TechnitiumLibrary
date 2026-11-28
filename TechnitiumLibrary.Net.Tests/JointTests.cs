using System;
using System.IO;
using System.Threading;
using TechnitiumLibrary.IO;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class JointTests
    {
        [Fact]
        public void JointFlushesABufferedDestinationWhenTheSourceEnds()
        {
            Pipe source = new Pipe();
            MemoryStream destination = new MemoryStream();
            WriteBufferedStream buffered = new WriteBufferedStream(destination, 64);
            Joint joint = new Joint(source.Stream2, buffered);

            byte[] payload = new byte[100];
            for (int i = 0; i < payload.Length; i++)
                payload[i] = (byte)(i + 1);

            using (ManualResetEventSlim disposed = new ManualResetEventSlim(false))
            {
                joint.Disposing += (s, e) => disposed.Set();
                joint.Start();

                source.Stream1.Write(payload, 0, payload.Length);
                source.Stream1.Dispose();

                Assert.True(disposed.Wait(TimeSpan.FromSeconds(5)));
                Assert.Equal(payload, destination.ToArray());
            }
        }

        [Fact]
        public void JointStillDeliversAnUnbufferedCopy()
        {
            Pipe source = new Pipe();
            MemoryStream destination = new MemoryStream();
            Joint joint = new Joint(source.Stream2, destination);

            byte[] payload = new byte[] { 8, 7, 6, 5, 4 };

            using (ManualResetEventSlim disposed = new ManualResetEventSlim(false))
            {
                joint.Disposing += (s, e) => disposed.Set();
                joint.Start();

                source.Stream1.Write(payload, 0, payload.Length);
                source.Stream1.Dispose();

                Assert.True(disposed.Wait(TimeSpan.FromSeconds(5)));
                Assert.Equal(payload, destination.ToArray());
            }
        }
    }
}
