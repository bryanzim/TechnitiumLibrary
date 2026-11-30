using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsConnectionSocketDisposalTests
    {
        private static DnsDatagram CreateRequest()
        {
            return new DnsDatagram(1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new DnsQuestionRecord[] { new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN) });
        }

        [Fact]
        public async Task ATlsHandshakeFailureClosesTheConnectedSocket()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                IPEndPoint serverEP = (IPEndPoint)listener.LocalEndpoint;

                // The server answers the ClientHello with plaintext junk and then waits for the client to close its end.
                Task<bool> serverSawClose = Task.Run(async delegate
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    {
                        NetworkStream stream = client.GetStream();
                        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\n\r\n"));

                        byte[] buffer = new byte[4096];
                        using (CancellationTokenSource timeout = new CancellationTokenSource(8000))
                        {
                            try
                            {
                                while (await stream.ReadAsync(buffer, timeout.Token) > 0)
                                { }

                                return true; //EOF: the client released its socket
                            }
                            catch (OperationCanceledException)
                            {
                                return false;
                            }
                            catch (System.IO.IOException)
                            {
                                return true; //reset by the client closing
                            }
                        }
                    }
                });

                NameServerAddress server = new NameServerAddress("dns.example", serverEP, DnsTransportProtocol.Tls);

                using (TlsClientConnection connection = new TlsClientConnection(server, null))
                {
                    Exception ex = await Record.ExceptionAsync(() => connection.QueryAsync(CreateRequest(), 4000, 1, CancellationToken.None));
                    Assert.NotNull(ex);

                    Assert.True(await serverSawClose.WaitAsync(TimeSpan.FromSeconds(15)), "the failed TLS handshake left the client socket open");
                }
            }
        }

        [Fact]
        public async Task AConnectFailureLeavesTheConnectionReusableWithoutAStaleSocket()
        {
            TcpListener closed = new TcpListener(IPAddress.Loopback, 0);
            closed.Start();
            IPEndPoint ep = (IPEndPoint)closed.LocalEndpoint;
            closed.Stop();

            NameServerAddress server = new NameServerAddress(ep, DnsTransportProtocol.Tcp);

            using (TcpClientConnection connection = new TcpClientConnection(server, null))
            {
                Exception first = await Record.ExceptionAsync(() => connection.QueryAsync(CreateRequest(), 2000, 1, CancellationToken.None));
                Exception second = await Record.ExceptionAsync(() => connection.QueryAsync(CreateRequest(), 2000, 1, CancellationToken.None));

                Assert.NotNull(first);
                Assert.NotNull(second);
            }
        }
    }
}
