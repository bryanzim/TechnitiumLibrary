using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyErrorResponseTests
    {
        const string Secret = "C:\\secret\\path\\connection string password=hunter2";

        [Fact]
        public void AGenericExceptionGetsAFixedBodyWithoutItsMessage()
        {
            HttpProxyServer.GetErrorResponse(new InvalidOperationException(Secret), out int status, out string content);

            Assert.Equal(500, status);
            Assert.Equal("<h1>500 Internal Server Error</h1>", content);
            Assert.DoesNotContain("hunter2", content);
        }

        [Fact]
        public void ANestedGenericExceptionAlsoLeaksNothing()
        {
            HttpProxyServer.GetErrorResponse(new AggregateException(new NullReferenceException(Secret)), out int status, out string content);

            Assert.Equal(500, status);
            Assert.DoesNotContain("hunter2", content);
        }

        [Fact]
        public void OnlyHttpProxyServerExceptionMessagesAreEchoedAndEncoded()
        {
            HttpProxyServer.GetErrorResponse(new HttpProxyServerException("Invalid <b>request</b>"), out int status, out string content);

            Assert.Equal(400, status);
            Assert.Contains("400 Bad Request", content);
            Assert.Contains("Invalid &lt;b&gt;request&lt;/b&gt;", content);
            Assert.DoesNotContain("<b>", content);
        }

        [Theory]
        [InlineData(SocketError.ConnectionRefused)]
        [InlineData(SocketError.HostNotFound)]
        [InlineData(SocketError.NetworkUnreachable)]
        [InlineData(SocketError.ConnectionReset)]
        public void ASocketExceptionMapsToBadGatewayWithoutItsMessage(SocketError error)
        {
            HttpProxyServer.GetErrorResponse(new SocketException((int)error), out int status, out string content);

            Assert.Equal(502, status);
            Assert.Equal("<h1>502 Bad Gateway</h1>", content);
        }

        [Fact]
        public void ATimedOutSocketOrTimeoutMapsToGatewayTimeout()
        {
            HttpProxyServer.GetErrorResponse(new SocketException((int)SocketError.TimedOut), out int status, out string content);
            Assert.Equal(504, status);
            Assert.Equal("<h1>504 Gateway Timeout</h1>", content);

            HttpProxyServer.GetErrorResponse(new TimeoutException(Secret), out status, out content);
            Assert.Equal(504, status);
            Assert.DoesNotContain("hunter2", content);
        }

        [Fact]
        public void AWrappedSocketExceptionIsStillClassified()
        {
            HttpProxyServer.GetErrorResponse(new IOException(Secret, new SocketException((int)SocketError.ConnectionRefused)), out int status, out string content);
            Assert.Equal(502, status);
            Assert.DoesNotContain("hunter2", content);

            HttpProxyServer.GetErrorResponse(new IOException(Secret, new SocketException((int)SocketError.TimedOut)), out status, out content);
            Assert.Equal(504, status);
        }

        [Fact]
        public void AClientRequestParseFailureIsABadRequestWithoutItsMessage()
        {
            HttpProxyServer.GetErrorResponse(new System.Net.Http.HttpRequestException(Secret), out int status, out string content);

            Assert.Equal(400, status);
            Assert.Equal("<h1>400 Bad Request</h1>", content);

            // but a transport failure wrapped by an HttpRequestException is an upstream problem
            HttpProxyServer.GetErrorResponse(new System.Net.Http.HttpRequestException(Secret, new SocketException((int)SocketError.ConnectionRefused)), out status, out content);
            Assert.Equal(502, status);
        }

        [Fact]
        public void AnUpstreamProxyFailureMapsToBadGateway()
        {
            HttpProxyServer.GetErrorResponse(new NetProxyException(Secret), out int status, out string content);

            Assert.Equal(502, status);
            Assert.DoesNotContain("hunter2", content);
        }

        [Fact]
        public async Task AnUnreachableDestinationReturnsBadGatewayOnTheWire()
        {
            int closedPort;
            using (TcpListener probe = new TcpListener(IPAddress.Loopback, 0))
            {
                probe.Start();
                closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
            }

            using HttpProxyServer server = new HttpProxyServer(allowLocalDestinations: true);
            using Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await client.ConnectAsync(server.LocalEndPoint);

            string target = "127.0.0.1:" + closedPort;
            await client.SendAsync(Encoding.ASCII.GetBytes("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"));

            string response = await ReadAllAsync(client);

            Assert.StartsWith("HTTP/1.1 502 Bad Gateway", response);
            Assert.DoesNotContain("Connection refused", response, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("actively refused", response, StringComparison.OrdinalIgnoreCase);
        }

        static async Task<string> ReadAllAsync(Socket socket)
        {
            using MemoryStream ms = new MemoryStream();
            byte[] buffer = new byte[4096];
            using System.Threading.CancellationTokenSource cts = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(15));

            try
            {
                while (true)
                {
                    int read = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
                    if (read < 1)
                        break;

                    ms.Write(buffer, 0, read);
                }
            }
            catch (SocketException)
            { }

            return Encoding.ASCII.GetString(ms.ToArray());
        }
    }
}
