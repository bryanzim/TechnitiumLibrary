using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksHandshakeTimeoutTests
    {
        [Fact]
        public void DefaultHandshakeTimeoutIsThirtySeconds()
        {
            Assert.Equal(30000, SocksProxy.DefaultHandshakeTimeoutMilliseconds);
        }

        [Fact]
        public void DefaultProxyConnectTimeoutIsThirtySeconds()
        {
            Assert.Equal(30000, NetProxy.DefaultConnectTimeoutMilliseconds);
        }

        [Fact]
        public async Task RequestAsync_TimesOutWhenProxyNeverReplies()
        {
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);

            using Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task connect = client.ConnectAsync(listener.LocalEndPoint!);
            using Socket server = await listener.AcceptAsync();
            await connect;

            using NetworkStream stream = new NetworkStream(client);
            SocksProxyRequest request = new SocksProxyRequest(SocksProxyRequestCommand.Connect, new IPEndPoint(IPAddress.Loopback, 80));

            Task<EndPoint> pending = SocksProxy.RequestAsync(stream, request, CancellationToken.None, 200);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(10)));
        }

        [Fact]
        public async Task GetTcpConnectionAsync_TimesOutWhenProxyNeverCompletesTheConnect()
        {
            // Fill a tiny accept backlog so further SYNs are dropped and the connect hangs.
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(0);

            EndPoint target = listener.LocalEndPoint!;
            System.Collections.Generic.List<Socket> fillers = new();

            try
            {
                for (int i = 0; i < 64; i++)
                {
                    try
                    {
                        Socket probe = await NetProxy.GetTcpConnectionAsync(target, 300, CancellationToken.None);
                        fillers.Add(probe);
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
                foreach (Socket s in fillers)
                    s.Dispose();
            }
        }

        [Fact]
        public async Task GetTcpConnectionAsync_HonoursCallerCancellation()
        {
            using CancellationTokenSource cts = new CancellationTokenSource();
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => NetProxy.GetTcpConnectionAsync(new IPEndPoint(IPAddress.Loopback, 9), 30000, cts.Token));
        }
    }
}
