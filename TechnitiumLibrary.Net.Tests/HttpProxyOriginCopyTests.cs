using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyOriginCopyTests
    {
        [Fact]
        public async Task NextOriginCopyWaitsUntilThePreviousCopyFinishes()
        {
            HttpProxyServer.OriginCopyGate gate = new HttpProxyServer.OriginCopyGate();
            TaskCompletionSource<bool> release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            List<string> events = new List<string>();

            gate.Attach(PreviousCopy());

            Task<int> waiting = gate.StopAndWaitAsync(delegate
            {
                events.Add("stop");
            });

            Assert.False(waiting.IsCompleted);
            Assert.Equal(1, gate.Generation);
            Assert.False(gate.Owns(0));
            Assert.True(gate.Owns(1));

            release.TrySetResult(true);
            int generation = await waiting;
            events.Add("start");
            gate.Attach(Task.CompletedTask);

            Assert.Equal(generation, gate.Generation);
            Assert.True(gate.Owns(generation));
            Assert.Equal(new string[] { "stop", "copy", "start" }, events.ToArray());

            async Task PreviousCopy()
            {
                await release.Task;
                events.Add("copy");
            }
        }

        [Fact]
        public async Task IsCopyRunningIsTrueUntilTheOriginCopyCompletes()
        {
            HttpProxyServer.OriginCopyGate gate = new HttpProxyServer.OriginCopyGate();
            TaskCompletionSource<bool> release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            gate.Attach(Wait());
            Assert.True(gate.IsCopyRunning);

            release.TrySetResult(true);
            await Task.Yield();
            await Task.Delay(10);

            Assert.False(gate.IsCopyRunning);

            async Task Wait()
            {
                await release.Task;
            }
        }
    }
}
