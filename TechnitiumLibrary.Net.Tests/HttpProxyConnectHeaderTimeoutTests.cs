using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyConnectHeaderTimeoutTests
    {
        [Fact]
        public void ConnectHeaderReadsHaveADefaultDeadline()
        {
            Assert.Equal(30000, HttpProxy.DefaultConnectHeaderTimeoutMilliseconds);
        }

        private static async Task<(Socket client, Socket server)> ConnectedPairAsync()
        {
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);

            Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task connect = client.ConnectAsync(listener.LocalEndPoint!);
            Socket server = await listener.AcceptAsync();
            await connect;
            return (client, server);
        }

        [Fact]
        public async Task ReadConnectHeaderAsync_StopsAtBlankLineAndLeavesPayloadUnread()
        {
            (Socket client, Socket server) = await ConnectedPairAsync();
            using (client)
            using (server)
            {
                await server.SendAsync(Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\nX: y\r\n\r\nPAYLOAD"));

                string header = await HttpProxy.ReadConnectHeaderAsync(client, CancellationToken.None);

                Assert.Equal("HTTP/1.0 200 OK\r\nX: y\r\n\r\n", header);

                byte[] rest = new byte[7];
                int read = 0;
                while (read < rest.Length)
                    read += await client.ReceiveAsync(rest.AsMemory(read), SocketFlags.None);

                Assert.Equal("PAYLOAD", Encoding.ASCII.GetString(rest));
            }
        }

        [Fact]
        public async Task ReadConnectHeaderAsync_ReassemblesHeaderSplitAcrossSegments()
        {
            (Socket client, Socket server) = await ConnectedPairAsync();
            using (client)
            using (server)
            {
                Task<string> read = HttpProxy.ReadConnectHeaderAsync(client, CancellationToken.None);

                await server.SendAsync(Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r"));
                await Task.Delay(50);
                await server.SendAsync(Encoding.ASCII.GetBytes("\n\r"));
                await Task.Delay(50);
                await server.SendAsync(Encoding.ASCII.GetBytes("\n"));

                Assert.Equal("HTTP/1.0 200 OK\r\n\r\n", await read.WaitAsync(TimeSpan.FromSeconds(10)));
            }
        }

        [Fact]
        public async Task ReadConnectHeaderAsync_HonoursCancellationWhenProxyStalls()
        {
            (Socket client, Socket server) = await ConnectedPairAsync();
            using (client)
            using (server)
            {
                await server.SendAsync(Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\n"));

                using CancellationTokenSource cts = new CancellationTokenSource(200);

                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => HttpProxy.ReadConnectHeaderAsync(client, cts.Token));
            }
        }

        [Fact]
        public async Task ReadConnectHeaderAsync_ThrowsWhenProxyClosesBeforeHeaderEnds()
        {
            (Socket client, Socket server) = await ConnectedPairAsync();
            using (client)
            {
                await server.SendAsync(Encoding.ASCII.GetBytes("HTTP/1.0 200"));
                server.Dispose();

                await Assert.ThrowsAsync<HttpProxyException>(() => HttpProxy.ReadConnectHeaderAsync(client, CancellationToken.None));
            }
        }

        [Fact]
        public async Task ReadConnectHeaderAsync_RejectsOversizedHeader()
        {
            (Socket client, Socket server) = await ConnectedPairAsync();
            using (client)
            using (server)
            {
                await server.SendAsync(new byte[HttpProxy.MaxConnectHeaderLength + 10].AsMemory());

                await Assert.ThrowsAsync<HttpProxyException>(() => HttpProxy.ReadConnectHeaderAsync(client, CancellationToken.None));
            }
        }
    }
}
