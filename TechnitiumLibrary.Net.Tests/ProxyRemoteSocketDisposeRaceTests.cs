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
    public sealed class ProxyRemoteSocketDisposeRaceTests
    {
        [Fact]
        public void AssignStoresTheSocketWhenTheOwnerIsLive()
        {
            Lock gate = new Lock();
            bool disposed = false;
            Socket slot = null;

            using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                Assert.True(HttpProxyServer.TryAssignSocket(gate, ref disposed, ref slot, socket));
                Assert.Same(socket, slot);
                Assert.False(IsDisposed(socket));
            }
        }

        [Fact]
        public void AssignDisposesTheSocketWhenTheOwnerIsAlreadyDisposed()
        {
            Lock gate = new Lock();
            bool disposed = true;
            Socket slot = null;

            Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            Assert.False(HttpProxyServer.TryAssignSocket(gate, ref disposed, ref slot, socket));
            Assert.Null(slot);
            Assert.True(IsDisposed(socket));
        }

        [Fact]
        public async Task HttpConnectSocketReturnedAfterTheServerIsDisposedIsClosed()
        {
            using (TcpListener origin = new TcpListener(IPAddress.Loopback, 0))
            {
                origin.Start();
                int originPort = ((IPEndPoint)origin.LocalEndpoint).Port;
                DelayedConnectionManager manager = new DelayedConnectionManager();
                Socket remote;

                HttpProxyServer proxy = new HttpProxyServer(manager);
                try
                {
                    using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
                    using (NetworkStream stream = client.GetStream())
                    {
                        string request = "CONNECT 127.0.0.1:" + originPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + originPort + "\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));

                        await manager.ConnectStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                        proxy.Dispose(); //disposes the session while its connect is still pending
                        remote = await manager.CompleteAsync(originPort);
                    }
                }
                finally
                {
                    proxy.Dispose();
                }

                await WaitForDisposedAsync(remote);
            }
        }

        [Fact]
        public async Task SocksConnectSocketReturnedAfterTheServerIsDisposedIsClosed()
        {
            using (TcpListener origin = new TcpListener(IPAddress.Loopback, 0))
            {
                origin.Start();
                int originPort = ((IPEndPoint)origin.LocalEndpoint).Port;
                DelayedConnectionManager manager = new DelayedConnectionManager();
                Socket remote;

                SocksProxyServer proxy = new SocksProxyServer(new IPEndPoint(IPAddress.Loopback, 0), manager);
                try
                {
                    using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
                    using (NetworkStream stream = client.GetStream())
                    {
                        await stream.WriteAsync(new byte[] { 5, 1, 0 });
                        byte[] negotiation = new byte[2];
                        await stream.ReadExactlyAsync(negotiation).AsTask().WaitAsync(TimeSpan.FromSeconds(5));

                        byte[] connect = new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, (byte)(originPort >> 8), (byte)originPort };
                        await stream.WriteAsync(connect);

                        await manager.ConnectStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                        proxy.Dispose();
                        remote = await manager.CompleteAsync(originPort);
                    }
                }
                finally
                {
                    proxy.Dispose();
                }

                await WaitForDisposedAsync(remote);
            }
        }

        static bool IsDisposed(Socket socket)
        {
            try
            {
                _ = socket.RemoteEndPoint;
                _ = socket.Available;
                return false;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
        }

        static async Task WaitForDisposedAsync(Socket socket)
        {
            for (int i = 0; i < 100; i++)
            {
                if (IsDisposed(socket))
                    return;

                await Task.Delay(50);
            }

            Assert.True(IsDisposed(socket), "The socket returned after the session was disposed was left open.");
        }

        sealed class DelayedConnectionManager : IProxyServerConnectionManager
        {
            readonly TaskCompletionSource<bool> _release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            readonly TaskCompletionSource<Socket> _socket = new TaskCompletionSource<Socket>(TaskCreationOptions.RunContinuationsAsynchronously);

            public TaskCompletionSource<bool> ConnectStarted { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            public async Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                ConnectStarted.TrySetResult(true);
                await _release.Task;
                return await _socket.Task;
            }

            //connects a real socket to the origin, hands it to the pending ConnectAsync, and returns it
            public async Task<Socket> CompleteAsync(int originPort)
            {
                Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, originPort));

                _socket.SetResult(socket);
                _release.SetResult(true);
                return socket;
            }

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family)
            {
                throw new NotSupportedException();
            }

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP)
            {
                throw new NotSupportedException();
            }
        }
    }
}
