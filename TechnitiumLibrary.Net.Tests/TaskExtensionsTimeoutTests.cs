using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

using TechTaskExtensions = TechnitiumLibrary.TaskExtensions;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TaskExtensionsTimeoutTests
    {
        [Fact]
        public async Task AnAbandonedTaskThatFailsWithAnotherExceptionStillReportsTimeout()
        {
            await Assert.ThrowsAsync<TimeoutException>(() => TechTaskExtensions.TimeoutAsync(async delegate (CancellationToken token)
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, token);
                }
                catch (OperationCanceledException)
                {
                    throw new ObjectDisposedException("socket");
                }
            }, 50));
        }

        [Fact]
        public async Task AnAbandonedGenericTaskThatFailsWithAnotherExceptionStillReportsTimeout()
        {
            await Assert.ThrowsAsync<TimeoutException>(() => TechTaskExtensions.TimeoutAsync<int>(async delegate (CancellationToken token)
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, token);
                    return 0;
                }
                catch (OperationCanceledException)
                {
                    throw new IOException("aborted");
                }
            }, 50));
        }

        [Fact]
        public async Task ACallerCancellationStillWinsOverAFailingAbandonedTask()
        {
            using CancellationTokenSource cts = new CancellationTokenSource(50);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TechTaskExtensions.TimeoutAsync(async delegate (CancellationToken token)
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, token);
                }
                catch (OperationCanceledException)
                {
                    throw new SocketException();
                }
            }, 30000, cts.Token));
        }

        [Fact]
        public async Task AFailureBeforeTheTimeoutIsStillPropagated()
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => TechTaskExtensions.TimeoutAsync(delegate (CancellationToken token)
            {
                return Task.FromException(new InvalidOperationException());
            }, 30000));
        }

        [Theory]
        [InlineData(-5, 0)]
        [InlineData(0, 0)]
        [InlineData(0.0001, 1)]
        [InlineData(0.4, 1)]
        [InlineData(1, 1)]
        [InlineData(1500, 1500)]
        [InlineData(1500.2, 1501)]
        public void ToTimeoutMillisecondsRoundsUpAndNeverReturnsNoTimeoutForAPositiveValue(double milliseconds, int expected)
        {
            Assert.Equal(expected, TechTaskExtensions.ToTimeoutMilliseconds(TimeSpan.FromMilliseconds(milliseconds)));
        }

        [Fact]
        public void ToTimeoutMillisecondsClampsInsteadOfOverflowing()
        {
            Assert.Equal(int.MaxValue, TechTaskExtensions.ToTimeoutMilliseconds(TimeSpan.MaxValue));
            Assert.Equal(int.MaxValue, TechTaskExtensions.ToTimeoutMilliseconds(TimeSpan.FromDays(365)));
            Assert.Equal(int.MaxValue, TechTaskExtensions.ToTimeoutMilliseconds(TimeSpan.FromMilliseconds(int.MaxValue)));
            Assert.Equal(0, TechTaskExtensions.ToTimeoutMilliseconds(TimeSpan.MinValue));
        }

        [Fact]
        public void TheIdleWatchdogAcceptsAnEnormousTimeout()
        {
            using IdleWatchdog watchdog = new IdleWatchdog(TimeSpan.MaxValue);

            Assert.False(watchdog.IsIdle);
            watchdog.Touch();
            Assert.False(watchdog.IsIdle);
        }

        [Fact]
        public async Task AnEnormousIdleTimeoutDoesNotBreakTheStreamCopy()
        {
            using MemoryStream source = new MemoryStream(new byte[] { 1, 2, 3 });
            using MemoryStream destination = new MemoryStream();

            await TechnitiumLibrary.IO.StreamExtensions.CopyToAsync(source, destination, TimeSpan.MaxValue);

            Assert.Equal(new byte[] { 1, 2, 3 }, destination.ToArray());
        }
    }
}
