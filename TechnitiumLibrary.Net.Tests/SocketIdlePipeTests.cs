using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocketIdlePipeTests
    {
        [Fact]
        public async Task CopyToAsyncTimesOutWhenPeerIsSilent()
        {
            using (Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                listener.Listen(1);

                Task<Socket> accept = listener.AcceptAsync();
                Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await client.ConnectAsync(listener.LocalEndPoint!);
                Socket server = await accept;

                using (client)
                using (server)
                {
                    await Assert.ThrowsAnyAsync<Exception>(() => client.CopyToAsync(server, 4096, TimeSpan.FromMilliseconds(100)));
                }
            }
        }

        [Fact]
        public void ForwardBodyIdleTimeoutIsPositive()
        {
            Assert.True(HttpProxyServer.ForwardBodyIdleTimeout > TimeSpan.Zero);
            Assert.Equal(120000, HttpProxyServer.ForwardBodyIdleTimeoutMilliseconds);
        }
    }
}
