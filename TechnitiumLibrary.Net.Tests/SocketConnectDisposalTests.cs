using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Http.Client;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    [Collection(ProcessHandleCountCollection.Name)]
    public sealed class SocketConnectDisposalTests
    {
        [Fact]
        public async Task RefusedProxyConnectThrowsAndCancelledConnectReleasesTheSocket()
        {
            DefaultProxyServerConnectionManager manager = new DefaultProxyServerConnectionManager();

            await Assert.ThrowsAnyAsync<SocketException>(() => manager.ConnectAsync(RefusedEndPoint()));
            await AssertNoHandleLeakAsync(() => CancelledAsync(token => manager.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 9), token)));
        }

        [Fact]
        public async Task RefusedTcpConnectThrowsAndCancelledConnectReleasesTheSocket()
        {
            await Assert.ThrowsAnyAsync<SocketException>(() => TcpConnectProbe.OpenAsync(RefusedEndPoint(), CancellationToken.None));
            await AssertNoHandleLeakAsync(() => CancelledAsync(token => TcpConnectProbe.OpenAsync(new IPEndPoint(IPAddress.Loopback, 9), token)));
        }

        [Fact]
        public async Task RefusedHttpsConnectThrowsAndCancelledConnectReleasesTheSocket()
        {
            IPEndPoint refused = RefusedEndPoint();

            await Assert.ThrowsAnyAsync<SocketException>(() => ConnectAsync(refused.Port, "https", CancellationToken.None));
            await AssertNoHandleLeakAsync(() => CancelledAsync(token => ConnectAsync(9, "https", token)));
        }

        [Fact]
        public async Task FailedTlsHandshakeReleasesTheSocket()
        {
            await Assert.ThrowsAnyAsync<IOException>(() => FailTlsHandshakeAsync());
            await AssertNoHandleLeakAsync(FailTlsHandshakeAsync, 12);
        }

        [Fact]
        public async Task SuccessfulConnectReturnsAnOpenSocket()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                IPEndPoint endPoint = (IPEndPoint)listener.LocalEndpoint;
                Task<TcpClient> accept = listener.AcceptTcpClientAsync();

                using (Socket proxySocket = await new DefaultProxyServerConnectionManager().ConnectAsync(endPoint))
                using (Socket directSocket = await TcpConnectProbe.OpenAsync(endPoint, CancellationToken.None))
                using (Stream httpStream = await ConnectCoreAsync(endPoint.Port, "http", CancellationToken.None))
                {
                    Assert.True(proxySocket.Connected);
                    Assert.True(directSocket.Connected);
                    Assert.True(httpStream.CanWrite);
                }

                using (TcpClient accepted = await accept)
                { }
            }
        }

        static async Task FailTlsHandshakeAsync()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                Task<TcpClient> accept = listener.AcceptTcpClientAsync();

                try
                {
                    Task connect = ConnectAsync(port, "https", CancellationToken.None);
                    using (TcpClient client = await accept)
                        client.Dispose();

                    await connect;
                }
                finally
                {
                    listener.Stop();
                }
            }
        }

        static async Task CancelledAsync(Func<CancellationToken, Task> connect)
        {
            using (CancellationTokenSource cancellation = new CancellationTokenSource())
            {
                cancellation.Cancel();

                try
                {
                    await connect(cancellation.Token);
                }
                finally
                { }
            }
        }

        static async Task ConnectAsync(int port, string scheme, CancellationToken cancellationToken)
        {
            using (Stream stream = await ConnectCoreAsync(port, scheme, cancellationToken))
            { }
        }

        static async Task<Stream> ConnectCoreAsync(int port, string scheme, CancellationToken cancellationToken)
        {
            HttpClientNetworkHandler handler = new HttpClientNetworkHandler();

            try
            {
                HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, scheme + "://127.0.0.1:" + port + "/");
                ConstructorInfo contextConstructor = typeof(SocketsHttpConnectionContext).GetConstructor(BindingFlags.Instance | BindingFlags.NonPublic, null, new Type[] { typeof(DnsEndPoint), typeof(HttpRequestMessage), typeof(long) }, null);
                SocketsHttpConnectionContext context = (SocketsHttpConnectionContext)contextConstructor.Invoke(new object[] { new DnsEndPoint("127.0.0.1", port), request, 0L });
                MethodInfo connect = typeof(HttpClientNetworkHandler).GetMethod("ConnectCallback", BindingFlags.Instance | BindingFlags.NonPublic);
                ValueTask<Stream> connectTask = (ValueTask<Stream>)connect.Invoke(handler, new object[] { context, cancellationToken });
                return await connectTask;
            }
            finally
            {
                handler.Dispose();
            }
        }

        static async Task AssertNoHandleLeakAsync(Func<Task> connect, int allowedGrowth = 6)
        {
            try
            {
                await connect();
            }
            catch (Exception)
            { }

            int before = Process.GetCurrentProcess().HandleCount;

            for (int i = 0; i < 16; i++)
            {
                try
                {
                    await connect();
                }
                catch (Exception)
                { }
            }

            int after = Process.GetCurrentProcess().HandleCount;
            Assert.True(after - before < allowedGrowth, "Socket handles were left open. Handle count grew from " + before + " to " + after + ".");
        }

        static IPEndPoint RefusedEndPoint()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                return new IPEndPoint(IPAddress.Loopback, port);
            }
        }

        sealed class TcpConnectProbe : NetProxy
        {
            public TcpConnectProbe()
                : base(NetProxyType.None, new IPEndPoint(IPAddress.Loopback, 9))
            { }

            protected override Task<Socket> ConnectAsync(EndPoint remoteEP, Socket viaSocket, CancellationToken cancellationToken)
            {
                throw new NotSupportedException();
            }

            public static Task<Socket> OpenAsync(EndPoint endPoint, CancellationToken cancellationToken)
            {
                return GetTcpConnectionAsync(endPoint, cancellationToken);
            }
        }
    }
}
