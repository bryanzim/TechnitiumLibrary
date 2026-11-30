using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpAssociateIdleTests
    {
        [Fact]
        public void TheIdleTimeoutMustBePositive()
        {
            using (SocksProxyServer server = new SocksProxyServer())
            {
                Assert.Equal(SocksProxyServer.DefaultUdpAssociateIdleTimeout, server.UdpAssociateIdleTimeout);
                Assert.Throws<ArgumentOutOfRangeException>(() => server.UdpAssociateIdleTimeout = TimeSpan.Zero);

                server.UdpAssociateIdleTimeout = TimeSpan.FromSeconds(30);
                Assert.Equal(TimeSpan.FromSeconds(30), server.UdpAssociateIdleTimeout);
            }
        }

        [Fact]
        public async Task AnIdleUdpAssociateSessionClosesTheControlConnection()
        {
            using (SocksProxyServer server = new SocksProxyServer())
            {
                server.UdpAssociateIdleTimeout = TimeSpan.FromMilliseconds(400);

                using (TcpClient client = new TcpClient())
                {
                    await client.ConnectAsync(IPAddress.Loopback, server.LocalEndPoint.Port);
                    NetworkStream stream = client.GetStream();

                    using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                    {
                        await stream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
                        await stream.ReadExactlyAsync(new byte[2], timeout.Token);

                        // UDP ASSOCIATE for 0.0.0.0:0
                        await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, timeout.Token);

                        byte[] reply = new byte[10];
                        await stream.ReadExactlyAsync(reply, timeout.Token);
                        Assert.Equal((byte)SocksProxyReplyCode.Succeeded, reply[1]);

                        // No datagrams are sent, so the session must end and the server must close the control connection.
                        int read;
                        try
                        {
                            read = await stream.ReadAsync(new byte[1], timeout.Token);
                        }
                        catch (System.IO.IOException ex) when (ex.InnerException is SocketException)
                        {
                            read = 0; // closed with a reset
                        }

                        Assert.Equal(0, read);
                    }
                }
            }
        }
    }
}
