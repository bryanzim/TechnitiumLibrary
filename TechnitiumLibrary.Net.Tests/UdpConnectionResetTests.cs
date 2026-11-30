using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpConnectionResetTests
    {
        private static IPEndPoint GetClosedUdpEndPoint()
        {
            using (Socket probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                return (IPEndPoint)probe.LocalEndPoint;
            }
        }

        // Sends to a closed loopback port, then reports whether a following receive was broken by the resulting ICMP error.
        private static async Task<bool> ReceiveFailsWithConnectionResetAsync(Func<ArraySegment<byte>, EndPoint, Task> send, Func<ArraySegment<byte>, Task> receive)
        {
            await send(new ArraySegment<byte>(new byte[] { 1, 2, 3 }), GetClosedUdpEndPoint());
            await Task.Delay(300);

            try
            {
                await receive(new ArraySegment<byte>(new byte[64])).WaitAsync(TimeSpan.FromMilliseconds(700));
                return false;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
            {
                return true;
            }
            catch (TimeoutException)
            {
                return false;
            }
        }

        [Fact]
        public void HelperIsANoOpOffWindowsAndSucceedsOnWindows()
        {
            using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                Assert.Equal(OperatingSystem.IsWindows(), UdpSocketHelper.TryDisableConnectionReset(socket));
        }

        [Fact]
        public async Task ControlSocketWithoutTheHelperIsResetByIcmp()
        {
            if (!OperatingSystem.IsWindows())
                return;

            using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));

                bool reset = await ReceiveFailsWithConnectionResetAsync(
                    (buffer, ep) => socket.SendToAsync(buffer, SocketFlags.None, ep),
                    buffer => socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0)));

                Assert.True(reset);
            }
        }

        [Fact]
        public async Task UdpAssociateHandlerSurvivesAnIcmpPortUnreachable()
        {
            if (!OperatingSystem.IsWindows())
                return;

            DefaultProxyServerConnectionManager manager = new DefaultProxyServerConnectionManager();

            using (IProxyServerUdpAssociateHandler handler = await manager.GetUdpAssociateHandlerAsync(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                bool reset = await ReceiveFailsWithConnectionResetAsync(
                    async (buffer, ep) => await handler.SendToAsync(buffer, ep),
                    async buffer => await handler.ReceiveFromAsync(buffer));

                Assert.False(reset);
            }
        }

        [Fact]
        public async Task UdpTunnelSocketSurvivesAnIcmpPortUnreachable()
        {
            if (!OperatingSystem.IsWindows())
                return;

            using (Socket tunnel = UdpTunnelProxy.OpenTunnelSocket(new IPEndPoint(IPAddress.Loopback, 53), null))
            {
                bool reset = await ReceiveFailsWithConnectionResetAsync(
                    (buffer, ep) => tunnel.SendToAsync(buffer, SocketFlags.None, ep),
                    buffer => tunnel.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0)));

                Assert.False(reset);
            }
        }
    }
}
