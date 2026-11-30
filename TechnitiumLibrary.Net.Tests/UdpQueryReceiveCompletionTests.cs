using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UdpQueryReceiveCompletionTests
    {
        [Fact]
        public async Task UdpQueryDoesNotReturnWhileTheReceiveIsStillUsingTheResponseBuffer()
        {
            using Socket server = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            server.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            IPEndPoint serverEP = (IPEndPoint)server.LocalEndPoint;

            using Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            IPEndPoint clientEP = (IPEndPoint)client.LocalEndPoint;

            using ManualResetEventSlim entered = new ManualResetEventSlim(false);
            using ManualResetEventSlim gate = new ManualResetEventSlim(false);

            byte[] response = new byte[64];

            bool IsResponseValid(int received)
            {
                entered.Set();
                gate.Wait(TimeSpan.FromSeconds(10)); //receive is still processing the datagram that was written into the response buffer
                return false;
            }

            Task<int> query = client.UdpQueryAsync(new ArraySegment<byte>(new byte[] { 1 }), response, serverEP, timeout: 200, retries: 1, isResponseValid: IsResponseValid);

            //reply to the query
            await server.SendToAsync(new ArraySegment<byte>(new byte[] { 9, 9, 9 }), SocketFlags.None, clientEP);

            Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));

            //the query timeout elapses while the receive is still busy with the buffer
            await Task.Delay(700);
            Assert.False(query.IsCompleted, "UdpQueryAsync returned while its receive was still using the caller's response buffer.");

            gate.Set();

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => query);
            Assert.Equal(SocketError.TimedOut, ex.SocketErrorCode);
        }

        [Fact]
        public async Task UdpQueryTimeoutLeavesNoReceivePendingOnTheSocket()
        {
            using Socket server = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            server.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            IPEndPoint serverEP = (IPEndPoint)server.LocalEndPoint;

            using Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            IPEndPoint clientEP = (IPEndPoint)client.LocalEndPoint;

            byte[] response = new byte[64];

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => client.UdpQueryAsync(new ArraySegment<byte>(new byte[] { 1 }), response, serverEP, timeout: 100, retries: 1));
            Assert.Equal(SocketError.TimedOut, ex.SocketErrorCode);

            //a late reply must not be written into the response buffer after the call returned
            await server.SendToAsync(new ArraySegment<byte>(new byte[] { 7, 7, 7 }), SocketFlags.None, clientEP);
            await Task.Delay(200);

            Assert.All(response, b => Assert.Equal(0, b));

            //the socket remains usable by the next receive
            byte[] next = new byte[64];
            SocketReceiveFromResult result = await client.ReceiveFromAsync(next, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0)).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(3, result.ReceivedBytes);
        }
    }
}
