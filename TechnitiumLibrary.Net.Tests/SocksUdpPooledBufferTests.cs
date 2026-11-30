using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpPooledBufferTests
    {
        [Fact]
        public async Task ManyDatagramsRoundTripThroughThePooledBuffers()
        {
            using (TcpListener controlListener = new TcpListener(IPAddress.Loopback, 0))
            {
                controlListener.Start();

                using (TcpClient controlClient = new TcpClient())
                {
                    await controlClient.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)controlListener.LocalEndpoint).Port);

                    using (TcpClient accepted = await controlListener.AcceptTcpClientAsync())
                    using (Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    using (Socket peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                        peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                        using (SocksProxyUdpAssociateHandler handler = new SocksProxyUdpAssociateHandler(controlClient.Client, udp, peer.LocalEndPoint))
                        {
                            IPEndPoint remote = new IPEndPoint(IPAddress.Parse("192.0.2.7"), 5300);

                            for (int i = 0; i < 100; i++)
                            {
                                //alternate sizes so a buffer reused with stale content from a longer datagram would be noticed
                                byte[] payload = new byte[(i % 2 == 0) ? 40 : 3];
                                Array.Fill(payload, (byte)(i + 1));

                                await peer.SendToAsync(Datagram(remote, payload), SocketFlags.None, udp.LocalEndPoint);

                                byte[] buffer = new byte[64];
                                using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                                {
                                    SocketReceiveFromResult result = await handler.ReceiveFromAsync(buffer, timeout.Token);

                                    Assert.Equal(payload.Length, result.ReceivedBytes);
                                    Assert.Equal(payload, buffer.AsSpan(0, result.ReceivedBytes).ToArray());
                                    Assert.Equal(remote, result.RemoteEndPoint);
                                }
                            }
                        }
                    }
                }
            }
        }

        [Fact]
        public async Task SendToAsyncBuildsTheSocksHeaderAndOnlyTheRequestedPayload()
        {
            using (TcpListener controlListener = new TcpListener(IPAddress.Loopback, 0))
            {
                controlListener.Start();

                using (TcpClient controlClient = new TcpClient())
                {
                    await controlClient.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)controlListener.LocalEndpoint).Port);

                    using (TcpClient accepted = await controlListener.AcceptTcpClientAsync())
                    using (Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    using (Socket relay = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                        relay.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                        using (SocksProxyUdpAssociateHandler handler = new SocksProxyUdpAssociateHandler(controlClient.Client, udp, relay.LocalEndPoint))
                        {
                            IPEndPoint remote = new IPEndPoint(IPAddress.Parse("192.0.2.7"), 0x1234);

                            //a long send first so any pooled array handed back for the short send holds stale bytes
                            await handler.SendToAsync(new byte[200], remote);
                            await ReceiveAsync(relay);

                            await handler.SendToAsync(new byte[] { 9, 8 }, remote);
                            byte[] datagram = await ReceiveAsync(relay);

                            Assert.Equal(new byte[] { 0, 0, 0, 1, 192, 0, 2, 7, 0x12, 0x34, 9, 8 }, datagram);
                        }
                    }
                }
            }
        }

        static async Task<byte[]> ReceiveAsync(Socket socket)
        {
            byte[] buffer = new byte[512];
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                SocketReceiveFromResult result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                return buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            }
        }

        static byte[] Datagram(IPEndPoint remote, byte[] payload)
        {
            byte[] datagram = new byte[10 + payload.Length];
            datagram[3] = (byte)SocksAddressType.IPv4Address;
            Buffer.BlockCopy(remote.Address.GetAddressBytes(), 0, datagram, 4, 4);
            datagram[8] = (byte)(remote.Port >> 8);
            datagram[9] = (byte)remote.Port;
            Buffer.BlockCopy(payload, 0, datagram, 10, payload.Length);
            return datagram;
        }
    }
}
