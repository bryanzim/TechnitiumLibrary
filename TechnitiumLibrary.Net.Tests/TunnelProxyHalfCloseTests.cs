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
    public sealed class TunnelProxyHalfCloseTests
    {
        static async Task<(Socket Remote, Socket Peer, TunnelProxy Tunnel, Socket Client)> OpenAsync()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<Socket> accepted = listener.AcceptSocketAsync();

                Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await remote.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
                Socket peer = await accepted;

                TunnelProxy tunnel = new TunnelProxy(remote, remote.RemoteEndPoint, false, false);

                Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await client.ConnectAsync(tunnel.TunnelEndPoint);

                return (remote, peer, tunnel, client);
            }
        }

        static async Task<string> ReadToEndAsync(Socket socket)
        {
            StringBuilder sb = new StringBuilder();
            byte[] buffer = new byte[256];

            using (CancellationTokenSource timeout = new CancellationTokenSource(5000))
            {
                while (true)
                {
                    int read = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                    if (read < 1)
                        return sb.ToString();

                    sb.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }
            }
        }

        static async Task WaitUntilAsync(Func<bool> condition)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (!condition())
            {
                Assert.True(DateTime.UtcNow < deadline, "Condition was not met in time.");
                await Task.Delay(25);
            }
        }

        [Fact]
        public async Task ClientHalfCloseStillReceivesTheCompleteReply()
        {
            (Socket remote, Socket peer, TunnelProxy tunnel, Socket client) = await OpenAsync();

            using (remote)
            using (peer)
            using (tunnel)
            using (client)
            {
                await client.SendAsync(Encoding.ASCII.GetBytes("request"));
                client.Shutdown(SocketShutdown.Send); //end of request; the reply is still expected

                //peer sees the request followed by the end of it
                Assert.Equal("request", await ReadToEndAsync(peer));

                //the tunnel must still be open for the reply
                Assert.False(tunnel.IsBroken);

                await Task.Delay(200);
                await peer.SendAsync(Encoding.ASCII.GetBytes("reply-part-1;"));
                await Task.Delay(100);
                await peer.SendAsync(Encoding.ASCII.GetBytes("reply-part-2"));
                peer.Shutdown(SocketShutdown.Send);

                Assert.Equal("reply-part-1;reply-part-2", await ReadToEndAsync(client));

                await WaitUntilAsync(() => tunnel.IsBroken); //disposed once both directions finished
            }
        }

        [Fact]
        public async Task ServerHalfCloseReachesTheClientWhileTheClientCanStillSend()
        {
            (Socket remote, Socket peer, TunnelProxy tunnel, Socket client) = await OpenAsync();

            using (remote)
            using (peer)
            using (tunnel)
            using (client)
            {
                await peer.SendAsync(Encoding.ASCII.GetBytes("banner"));
                peer.Shutdown(SocketShutdown.Send);

                Assert.Equal("banner", await ReadToEndAsync(client));
                Assert.False(tunnel.IsBroken);

                //client can still send to the peer, which is still reading
                await client.SendAsync(Encoding.ASCII.GetBytes("late"));
                client.Shutdown(SocketShutdown.Send);

                Assert.Equal("late", await ReadToEndAsync(peer));

                await WaitUntilAsync(() => tunnel.IsBroken);
            }
        }

        [Fact]
        public async Task AbruptCloseOfOneSideStillDisposesTheTunnelAtOnce()
        {
            (Socket remote, Socket peer, TunnelProxy tunnel, Socket client) = await OpenAsync();

            using (remote)
            using (tunnel)
            using (client)
            {
                peer.LingerState = new LingerOption(true, 0); //close with RST
                peer.Close();

                await WaitUntilAsync(() => tunnel.IsBroken);
            }
        }
    }
}
