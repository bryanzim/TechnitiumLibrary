using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3DeadlineTests
    {
        [Fact]
        public void DefaultsBoundConnectAndCommands()
        {
            Pop3Client client = new Pop3Client("localhost", 110, "user", "pass");

            Assert.Equal(Pop3Client.DefaultConnectTimeoutMilliseconds, client.ConnectTimeoutMilliseconds);
            Assert.Equal(Pop3Client.DefaultConnectDeadlineMilliseconds, client.ConnectDeadlineMilliseconds);
            Assert.Equal(Pop3Client.DefaultCommandDeadlineMilliseconds, client.CommandDeadlineMilliseconds);
            Assert.True(Pop3Client.DefaultConnectDeadlineMilliseconds >= Pop3Client.DefaultConnectTimeoutMilliseconds);
        }

        [Fact]
        public void ConnectToAnUnresponsiveHostFailsQuickly()
        {
            // TEST-NET-1 is not routed; depending on the network the connect either stays pending (timeout) or is refused outright.
            Pop3Client client = new Pop3Client("192.0.2.1", 110, "user", "pass", preferSecureAuth: false)
            {
                ConnectTimeoutMilliseconds = 300,
                ConnectDeadlineMilliseconds = 1000
            };

            Stopwatch watch = Stopwatch.StartNew();
            Exception ex = Record.Exception(() => client.Connect());

            Assert.NotNull(ex);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "Connect took " + watch.Elapsed);
        }

        [Fact]
        public async Task ATricklingGreetingIsCutOffByTheConnectDeadline()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            using (CancellationTokenSource stop = new CancellationTokenSource())
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient accepted = await listener.AcceptTcpClientAsync())
                    {
                        NetworkStream stream = accepted.GetStream();
                        byte[] one = Encoding.ASCII.GetBytes("+");

                        try
                        {
                            // One byte every 100 ms and never a line end: each read succeeds, so only an overall deadline can end it.
                            while (!stop.IsCancellationRequested)
                            {
                                await stream.WriteAsync(one, stop.Token);
                                await Task.Delay(100, stop.Token);
                            }
                        }
                        catch
                        { }
                    }
                });

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", preferSecureAuth: false)
                {
                    ConnectDeadlineMilliseconds = 700
                };

                Stopwatch watch = Stopwatch.StartNew();
                Pop3Exception ex = await Task.Run(() => Assert.Throws<Pop3Exception>(() => client.Connect()));

                Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "Connect took " + watch.Elapsed);
                Assert.Contains("allowed time", ex.Message);

                stop.Cancel();
                await server;
            }
        }

        [Fact]
        public async Task ATricklingMessageBodyIsCutOffByTheCommandDeadline()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            using (CancellationTokenSource stop = new CancellationTokenSource())
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient accepted = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = accepted.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                    {
                        try
                        {
                            await writer.WriteLineAsync("+OK POP3");
                            await reader.ReadLineAsync(); // USER
                            await writer.WriteLineAsync("+OK");
                            await reader.ReadLineAsync(); // PASS
                            await writer.WriteLineAsync("+OK");
                            await reader.ReadLineAsync(); // RETR
                            await writer.WriteLineAsync("+OK");

                            // Well-formed lines, one every 100 ms, with no terminating ".".
                            while (!stop.IsCancellationRequested)
                            {
                                await writer.WriteLineAsync("Subject: slow");
                                await Task.Delay(100, stop.Token);
                            }
                        }
                        catch
                        { }
                    }
                });

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", preferSecureAuth: false)
                {
                    CommandDeadlineMilliseconds = 700
                };

                await Task.Run(() => client.Connect());

                Stopwatch watch = Stopwatch.StartNew();
                Pop3Exception ex = await Task.Run(() => Assert.Throws<Pop3Exception>(() => client.RETR(1)));

                Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "RETR took " + watch.Elapsed);
                Assert.Contains("allowed time", ex.Message);

                stop.Cancel();
                await server;
            }
        }

        [Fact]
        public async Task AResponsiveSessionIsNotAffectedByTheDeadlines()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient accepted = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = accepted.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                    {
                        await writer.WriteLineAsync("+OK POP3");
                        await reader.ReadLineAsync(); // USER
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync(); // PASS
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync(); // STAT
                        await writer.WriteLineAsync("+OK 2 120");
                        await reader.ReadLineAsync(); // RETR
                        await writer.WriteLineAsync("+OK");
                        await writer.WriteLineAsync("Subject: hi");
                        await writer.WriteLineAsync(".");
                        await reader.ReadLineAsync(); // QUIT
                        await writer.WriteLineAsync("+OK");
                    }
                });

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", preferSecureAuth: false)
                {
                    ConnectDeadlineMilliseconds = 5000,
                    CommandDeadlineMilliseconds = 5000
                };

                await Task.Run(() =>
                {
                    client.Connect();

                    Pop3Stats stats = client.STAT();
                    Assert.Equal(2, stats.TotalMessages);

                    byte[] body = client.RETR(1);
                    Assert.Equal("Subject: hi\r\n", Encoding.Latin1.GetString(body));

                    client.Close();
                });

                await server;
            }
        }
    }
}
