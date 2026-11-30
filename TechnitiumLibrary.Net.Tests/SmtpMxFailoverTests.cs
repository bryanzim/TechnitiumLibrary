using System;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpMxFailoverTests
    {
        [Fact]
        public void ANullMxIsRejectedAndARealNameIsNot()
        {
            Assert.True(SmtpClientEx.IsNullMailExchanger(null));
            Assert.True(SmtpClientEx.IsNullMailExchanger(""));
            Assert.True(SmtpClientEx.IsNullMailExchanger("."));
            Assert.True(SmtpClientEx.IsNullMailExchanger(" . "));
            Assert.False(SmtpClientEx.IsNullMailExchanger("mail.example"));
            Assert.False(SmtpClientEx.IsNullMailExchanger("127.0.0.1"));
        }

        [Fact]
        public void TheNextExchangerIsUsedOnlyWhenNoRecipientWasAccepted()
        {
            SmtpFailedRecipientException one = new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "a@a.example");
            SmtpFailedRecipientException two = new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "b@a.example");
            SmtpFailedRecipientsException both = new SmtpFailedRecipientsException("rejected", new SmtpFailedRecipientException[] { one, two });

            Assert.True(SmtpClientEx.ShouldTryNextMailExchanger(one, 1));
            Assert.False(SmtpClientEx.ShouldTryNextMailExchanger(one, 2));
            Assert.True(SmtpClientEx.ShouldTryNextMailExchanger(both, 2));
            Assert.False(SmtpClientEx.ShouldTryNextMailExchanger(both, 3));
            Assert.True(SmtpClientEx.ShouldTryNextMailExchanger(new SmtpException("connection refused"), 2));
            Assert.False(SmtpClientEx.ShouldTryNextMailExchanger(null, 1));
        }

        [Fact]
        public async Task ANullMxFailsWithoutTryingAnotherHost()
        {
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                smtp.DnsClient = new MxClient("");
                smtp.DirectDeliveryPort = 1;
                smtp.Timeout = 2000;

                SmtpException ex = await Assert.ThrowsAsync<SmtpException>(() => smtp.SendMailAsync(message));
                Assert.Contains("does not accept mail", ex.Message);
            }
        }

        [Fact]
        public async Task AFailedExchangerIsRetriedWhenNoRecipientWasAccepted()
        {
            using (DropFirstSmtp server = new DropFirstSmtp())
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "body"))
            {
                server.Start();
                smtp.DnsClient = new MxClient("127.0.0.1", "127.0.0.1");
                smtp.AllowPrivateMailExchangers = true;
                smtp.DirectDeliveryPort = server.Port;
                smtp.Timeout = 8000;

                await smtp.SendMailAsync(message);

                Assert.True(server.Delivered);
            }
        }

        sealed class MxClient : IDnsClient
        {
            readonly string[] _exchanges;

            public MxClient(params string[] exchanges)
            {
                _exchanges = exchanges;
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord[] answers = new DnsResourceRecord[_exchanges.Length];

                for (int i = 0; i < _exchanges.Length; i++)
                    answers[i] = new DnsResourceRecord(question.Name, DnsResourceRecordType.MX, DnsClass.IN, 300, new DnsMXRecordData((ushort)((i + 1) * 10), _exchanges[i]));

                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, answers));
            }
        }

        sealed class DropFirstSmtp : IDisposable
        {
            TcpListener _listener;
            int _accepted;
            public bool Delivered;

            public int Port
            { get { return ((IPEndPoint)_listener.LocalEndpoint).Port; } }

            public void Start()
            {
                _listener = new TcpListener(IPAddress.Loopback, 0);
                _listener.Start();
                Task.Run(AcceptLoop);
            }

            async Task AcceptLoop()
            {
                while (true)
                {
                    TcpClient client;

                    try
                    {
                        client = await _listener.AcceptTcpClientAsync();
                    }
                    catch
                    {
                        return;
                    }

                    if (Interlocked.Increment(ref _accepted) == 1)
                    {
                        client.Dispose();
                        continue;
                    }

                    _ = Task.Run(() => Complete(client));
                }
            }

            async Task Complete(TcpClient client)
            {
                using (client)
                using (NetworkStream stream = client.GetStream())
                {
                    await Write(stream, "220 localhost\r\n");
                    bool data = false;

                    while (true)
                    {
                        string line = await ReadLine(stream);
                        if (line == null)
                            return;

                        if (data)
                        {
                            if (line == ".")
                            {
                                Delivered = true;
                                await Write(stream, "250 OK\r\n");
                                data = false;
                            }

                            continue;
                        }

                        if (line.StartsWith("DATA", StringComparison.OrdinalIgnoreCase))
                        {
                            data = true;
                            await Write(stream, "354 Start\r\n");
                        }
                        else if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase))
                        {
                            await Write(stream, "221 Bye\r\n");
                            return;
                        }
                        else
                        {
                            await Write(stream, "250 OK\r\n");
                        }
                    }
                }
            }

            static Task Write(NetworkStream stream, string text)
            {
                return stream.WriteAsync(Encoding.ASCII.GetBytes(text)).AsTask();
            }

            static async Task<string> ReadLine(NetworkStream stream)
            {
                using (System.IO.MemoryStream buffer = new System.IO.MemoryStream())
                {
                    byte[] one = new byte[1];

                    while (true)
                    {
                        int read = await stream.ReadAsync(one);
                        if (read < 1)
                            return buffer.Length == 0 ? null : Encoding.ASCII.GetString(buffer.ToArray());

                        if (one[0] == (byte)'\n')
                            return Encoding.ASCII.GetString(buffer.ToArray()).TrimEnd('\r');

                        buffer.WriteByte(one[0]);
                    }
                }
            }

            public void Dispose()
            {
                try
                {
                    _listener?.Stop();
                }
                catch
                { }
            }
        }
    }
}
