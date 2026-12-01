using System;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksUdpDatagramTests
    {
        [Fact]
        public async Task ABadDatagramIsSkippedAndTheAssociationStaysOpen()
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
                            await peer.SendToAsync(new byte[] { 0, 0, 0 }, SocketFlags.None, udp.LocalEndPoint); // too short
                            await peer.SendToAsync(new byte[] { 0, 0, 1, 0x01, 127, 0, 0, 1, 0, 53, 9 }, SocketFlags.None, udp.LocalEndPoint); // FRAG != 0
                            await peer.SendToAsync(new byte[] { 0, 0, 0, 0x02, 0, 0 }, SocketFlags.None, udp.LocalEndPoint); // unknown ATYP
                            await peer.SendToAsync(new byte[] { 0, 0, 0, 0x01, 127, 0, 0 }, SocketFlags.None, udp.LocalEndPoint); // truncated IPv4
                            await peer.SendToAsync(new byte[] { 0, 0, 0, 0x03, 5, (byte)'a' }, SocketFlags.None, udp.LocalEndPoint); // truncated domain
                            await peer.SendToAsync(new byte[] { 0, 0, 0, 0x03, 1, 0xC3, 0, 53, 1 }, SocketFlags.None, udp.LocalEndPoint); // non-ASCII domain
                            await peer.SendToAsync(Ipv4Datagram(IPAddress.Loopback, 53, new byte[] { 0x68, 0x69 }), SocketFlags.None, udp.LocalEndPoint);

                            byte[] buffer = new byte[16];
                            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                            {
                                SocketReceiveFromResult result = await handler.ReceiveFromAsync(buffer, timeout.Token);
                                Assert.Equal(2, result.ReceivedBytes);
                                Assert.Equal(0x68, buffer[0]);
                                Assert.Equal(0x69, buffer[1]);
                                Assert.Equal(new IPEndPoint(IPAddress.Loopback, 53), result.RemoteEndPoint);
                            }

                            await peer.SendToAsync(Ipv4Datagram(IPAddress.Loopback, 53, new byte[] { 7 }), SocketFlags.None, udp.LocalEndPoint);

                            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                            {
                                SocketReceiveFromResult result = await handler.ReceiveFromAsync(buffer, timeout.Token);
                                Assert.Equal(1, result.ReceivedBytes);
                                Assert.Equal(7, buffer[0]);
                            }

                            Assert.True(handler.ProxyConnected);
                        }
                    }
                }
            }
        }

        [Fact]
        public async Task TheProxyKeepsForwardingAfterAMalformedDatagram()
        {
            using (SocksProxyServer server = new SocksProxyServer(new IPEndPoint(IPAddress.Loopback, 0)))
            using (Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                IPEndPoint listenerEndPoint = (IPEndPoint)listener.LocalEndPoint;

                SocksProxy proxy = new SocksProxy(server.LocalEndPoint);
                using (SocksProxyUdpAssociateHandler associate = await proxy.UdpAssociateAsync())
                {
                    Socket clientUdp = (Socket)typeof(SocksProxyUdpAssociateHandler).GetField("_udpSocket", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(associate);
                    EndPoint relay = associate.ProxyUdpRelayEndPoint;

                    await clientUdp.SendToAsync(new byte[] { 0, 0, 0 }, SocketFlags.None, relay);
                    await clientUdp.SendToAsync(new byte[] { 0, 0, 0, 0x02 }, SocketFlags.None, relay);
                    await clientUdp.SendToAsync(new byte[] { 0, 0, 1, 0x01, 127, 0, 0, 1, 0, 9, 3 }, SocketFlags.None, relay);

                    byte[] first = new byte[] { 4, 5, 6 };
                    byte[] second = new byte[] { 8 };
                    await associate.SendToAsync(first, listenerEndPoint);
                    byte[] received = await ReceiveAsync(listener);
                    Assert.Equal(first, received);

                    await associate.SendToAsync(second, listenerEndPoint);
                    received = await ReceiveAsync(listener);
                    Assert.Equal(second, received);
                    Assert.True(associate.ProxyConnected);
                }
            }
        }

        static async Task<byte[]> ReceiveAsync(Socket socket)
        {
            byte[] buffer = new byte[32];
            using (CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                SocketReceiveFromResult result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
                byte[] payload = new byte[result.ReceivedBytes];
                Buffer.BlockCopy(buffer, 0, payload, 0, result.ReceivedBytes);
                return payload;
            }
        }

        static byte[] Ipv4Datagram(IPAddress address, int port, byte[] payload)
        {
            byte[] datagram = new byte[10 + payload.Length];
            datagram[3] = (byte)SocksAddressType.IPv4Address;
            Buffer.BlockCopy(address.GetAddressBytes(), 0, datagram, 4, 4);
            datagram[8] = (byte)(port >> 8);
            datagram[9] = (byte)port;
            Buffer.BlockCopy(payload, 0, datagram, 10, payload.Length);
            return datagram;
        }

        static byte[] DomainDatagram(string domain, int port, byte[] payload)
        {
            byte[] name = Encoding.ASCII.GetBytes(domain);
            byte[] datagram = new byte[7 + name.Length + payload.Length];
            datagram[3] = (byte)SocksAddressType.DomainName;
            datagram[4] = (byte)name.Length;
            Buffer.BlockCopy(name, 0, datagram, 5, name.Length);
            int portOffset = 5 + name.Length;
            datagram[portOffset] = (byte)(port >> 8);
            datagram[portOffset + 1] = (byte)port;
            Buffer.BlockCopy(payload, 0, datagram, portOffset + 2, payload.Length);
            return datagram;
        }
    }
}
