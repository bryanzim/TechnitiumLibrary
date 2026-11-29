using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class LoadBalancingTimerSafetyTests
    {
        private sealed class FailingManager : IProxyServerConnectionManager
        {
            public bool ResolvesDestinationsLocally
            { get { return true; } }

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default) => throw new SocketException((int)SocketError.ConnectionRefused);

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family) => throw new NotSupportedException();

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new NotSupportedException();
        }

        [Fact]
        public void DisposedFlagIsVolatile()
        {
            FieldInfo field = typeof(LoadBalancingProxyServerConnectionManager).GetField("_disposed", BindingFlags.Instance | BindingFlags.NonPublic);

            Assert.NotNull(field);
            Assert.Contains(field.GetRequiredCustomModifiers(), t => t == typeof(System.Runtime.CompilerServices.IsVolatile));
        }

        [Fact]
        public async Task ThrowingErrorsSubscriberDoesNotCrashTheTimerCallback()
        {
            int raised = 0;

            using LoadBalancingProxyServerConnectionManager lb = new LoadBalancingProxyServerConnectionManager(
                new IProxyServerConnectionManager[] { new FailingManager() },
                new IProxyServerConnectionManager[0],
                new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) });

            lb.Errors += delegate (object sender, Exception ex)
            {
                Interlocked.Increment(ref raised);
                throw new InvalidOperationException("subscriber failure");
            };

            //the initial timer tick fires after one second; an unguarded subscriber exception in the async void callback would crash the test host
            for (int i = 0; i < 100 && Volatile.Read(ref raised) == 0; i++)
                await Task.Delay(100);

            await Task.Delay(300);

            Assert.True(Volatile.Read(ref raised) >= 1);
        }

        [Fact]
        public async Task DisposeWhileTimerIsPendingIsSafe()
        {
            LoadBalancingProxyServerConnectionManager lb = new LoadBalancingProxyServerConnectionManager(
                new IProxyServerConnectionManager[] { new FailingManager() },
                new IProxyServerConnectionManager[0],
                new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) });

            await Task.Delay(1100);
            lb.Dispose();
            lb.Dispose();

            await Task.Delay(200);
        }
    }
}
