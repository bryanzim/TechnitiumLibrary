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
    public sealed class Pop3QuitDeadlineTests
    {
        [Fact]
        public void DefaultQuitDeadlineIsShort()
        {
            Pop3Client client = new Pop3Client("localhost", 110, "user", "pass", preferSecureAuth: false);

            Assert.Equal(Pop3Client.DefaultQuitDeadlineMilliseconds, client.QuitDeadlineMilliseconds);
            Assert.InRange(Pop3Client.DefaultQuitDeadlineMilliseconds, 1000, 10000);
        }

        // Logs in, then swallows QUIT without ever replying (optionally trickling bytes without a line end) until stopped.
        static Task RunServer(TcpListener listener, bool trickle, CancellationToken stop)
        {
            return Task.Run(async () =>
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
                        await reader.ReadLineAsync(); // QUIT

                        byte[] one = Encoding.ASCII.GetBytes("+");

                        while (!stop.IsCancellationRequested)
                        {
                            if (trickle)
                                await stream.WriteAsync(one, stop);

                            await Task.Delay(100, stop);
                        }
                    }
                    catch
                    { }
                }
            });
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public async Task UnresponsiveServerCannotHoldCloseOrDispose(bool dispose, bool trickle)
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            using (CancellationTokenSource stop = new CancellationTokenSource())
            {
                listener.Start();
                Task server = RunServer(listener, trickle, stop.Token);

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", preferSecureAuth: false)
                {
                    QuitDeadlineMilliseconds = 500
                };

                await Task.Run(() => client.Connect());

                Stopwatch watch = Stopwatch.StartNew();
                await Task.Run(() =>
                {
                    if (dispose)
                        client.Dispose();
                    else
                        client.Close();
                });

                Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), "Teardown took " + watch.Elapsed);

                stop.Cancel();
                await server;
            }
        }

        [Fact]
        public async Task ResponsiveServerStillGetsAQuitAndItsReplyIsConsumed()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                TaskCompletionSource<string> quit = new TaskCompletionSource<string>();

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
                        quit.SetResult(await reader.ReadLineAsync());
                        await writer.WriteLineAsync("+OK bye");
                    }
                });

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", preferSecureAuth: false);

                await Task.Run(() =>
                {
                    client.Connect();
                    client.Close();
                });

                Assert.Equal("QUIT", await quit.Task.WaitAsync(TimeSpan.FromSeconds(5)));
                await server;
            }
        }
    }
}
