using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ConnectTimeoutTests
    {
        private static Socket CreateSaturableListener()
        {
            // A tiny accept backlog that is never drained makes further SYNs hang instead of completing.
            Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(0);
            return listener;
        }

        private static async Task AssertEventuallyTimesOutAsync(Func<Task<IDisposable>> connect)
        {
            List<IDisposable> fillers = new List<IDisposable>();

            try
            {
                for (int i = 0; i < 64; i++)
                {
                    try
                    {
                        fillers.Add(await connect().WaitAsync(TimeSpan.FromSeconds(20)));
                    }
                    catch (OperationCanceledException)
                    {
                        return; // the bounded connect gave up instead of hanging
                    }
                }

                Assert.Fail("Could not saturate the listener backlog on this host.");
            }
            finally
            {
                foreach (IDisposable d in fillers)
                    d.Dispose();
            }
        }

        [Fact]
        public void DefaultConnectTimeoutMatchesNetProxy()
        {
            Assert.Equal(NetProxy.DefaultConnectTimeoutMilliseconds, new DefaultProxyServerConnectionManager().ConnectTimeoutMilliseconds);
            Assert.Equal(30000, new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback).ConnectTimeoutMilliseconds);
        }

        [Fact]
        public async Task DefaultManagerConnectTimesOut()
        {
            using Socket listener = CreateSaturableListener();
            DefaultProxyServerConnectionManager manager = new DefaultProxyServerConnectionManager();
            manager.ConnectTimeoutMilliseconds = 300;

            await AssertEventuallyTimesOutAsync(async () => (IDisposable)await manager.ConnectAsync(listener.LocalEndPoint));
        }

        [Fact]
        public async Task InterfaceBoundManagerConnectTimesOut()
        {
            using Socket listener = CreateSaturableListener();
            InterfaceBoundProxyServerConnectionManager manager = new InterfaceBoundProxyServerConnectionManager(IPAddress.Loopback);
            manager.ConnectTimeoutMilliseconds = 300;

            await AssertEventuallyTimesOutAsync(async () => (IDisposable)await manager.ConnectAsync(listener.LocalEndPoint));
        }

        [Fact]
        public async Task TunnelProxyCreateTimesOut()
        {
            using Socket listener = CreateSaturableListener();

            await AssertEventuallyTimesOutAsync(async () => (IDisposable)await TunnelProxy.CreateTunnelProxyAsync(listener.LocalEndPoint, false, false, null, 300, CancellationToken.None));
        }

        [Fact]
        public async Task CallerCancellationStillWins()
        {
            DefaultProxyServerConnectionManager manager = new DefaultProxyServerConnectionManager();
            using CancellationTokenSource cts = new CancellationTokenSource();
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => manager.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 9), cts.Token));
        }
    }
}
