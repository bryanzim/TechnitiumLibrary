using System;
using System.Collections.Generic;
using System.IO;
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
    public sealed class SmtpDomainEnvelopeTests
    {
        [Fact]
        public void DomainEnvelopeKeepsEveryHeaderAndLimitsTheFirstPass()
        {
            using (MailMessage message = new MailMessage())
            {
                message.To.Add("a@a.example");
                message.To.Add("b@b.example");
                message.CC.Add("c@a.example");
                message.Bcc.Add("d@b.example");

                using (SmtpClientEx.InstallDomainEnvelope(message, "a.example"))
                {
                    Assert.Equal(new string[] { "a@a.example" }, ReadPass(message.To));
                    Assert.Equal(new string[] { "a@a.example", "b@b.example" }, ReadHeaderPass(message.To));
                    Assert.Equal(new string[] { "c@a.example" }, ReadPass(message.CC));
                    Assert.Equal(new string[] { "c@a.example" }, ReadHeaderPass(message.CC));
                    Assert.Empty(ReadPass(message.Bcc));
                }

                using (SmtpClientEx.InstallDomainEnvelope(message, "b.example"))
                {
                    Assert.Equal(new string[] { "b@b.example" }, ReadPass(message.To));
                    Assert.Equal(new string[] { "a@a.example", "b@b.example" }, ReadHeaderPass(message.To));
                    Assert.Empty(ReadPass(message.CC));
                    Assert.Equal(new string[] { "c@a.example" }, ReadHeaderPass(message.CC));
                    Assert.Equal(new string[] { "d@b.example" }, ReadPass(message.Bcc));
                }

                Assert.Equal(2, message.To.Count);
                Assert.Equal("c@a.example", Assert.Single(message.CC).Address);
                Assert.Equal("d@b.example", Assert.Single(message.Bcc).Address);
            }
        }

        [Fact]
        public async Task EachDomainGetsItsOwnEnvelopeAndAFailureDoesNotStopTheNextDomain()
        {
            using (CaptureSmtpServer server = new CaptureSmtpServer(failFirstConnection: true))
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage())
            {
                server.Start();
                smtp.DnsClient = new LocalMxClient();
                smtp.AllowPrivateMailExchangers = true;
                smtp.DirectDeliveryPort = server.Port;
                smtp.Timeout = 8000;

                message.From = new MailAddress("from@a.example");
                message.To.Add("a@a.example");
                message.To.Add("b@b.example");
                message.CC.Add("c@a.example");
                message.Bcc.Add("d@b.example");
                message.Subject = "hello";
                message.Body = "body";

                await Assert.ThrowsAnyAsync<Exception>(() => smtp.SendMailAsync(message));

                Assert.Equal(2, message.To.Count);
                Assert.Equal("a@a.example", message.To[0].Address);
                Assert.Equal("b@b.example", message.To[1].Address);
                Assert.Equal("c@a.example", Assert.Single(message.CC).Address);
                Assert.Equal("d@b.example", Assert.Single(message.Bcc).Address);

                SmtpTransaction delivered = await server.WaitForRecipientAsync("b@b.example");
                Assert.Contains("b@b.example", delivered.Recipients);
                Assert.Contains("d@b.example", delivered.Recipients);
                Assert.DoesNotContain("a@a.example", delivered.Recipients);
                Assert.DoesNotContain("c@a.example", delivered.Recipients);
                Assert.Contains("a@a.example", delivered.Data);
                Assert.Contains("b@b.example", delivered.Data);
                Assert.Contains("c@a.example", delivered.Data);
                Assert.DoesNotContain("d@b.example", delivered.Data);
            }
        }

        [Fact]
        public async Task ASuccessfulDomainDeliveryKeepsHeadersAndUsesOnlyThatDomainEnvelope()
        {
            using (CaptureSmtpServer server = new CaptureSmtpServer(failFirstConnection: false))
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage())
            {
                server.Start();
                smtp.DnsClient = new LocalMxClient();
                smtp.AllowPrivateMailExchangers = true;
                smtp.DirectDeliveryPort = server.Port;
                smtp.Timeout = 8000;

                message.From = new MailAddress("from@a.example");
                message.To.Add("a@a.example");
                message.To.Add("b@b.example");
                message.CC.Add("c@a.example");
                message.Bcc.Add("d@b.example");
                message.Subject = "hello";
                message.Body = "body";

                await smtp.SendMailAsync(message);

                SmtpTransaction domainA = await server.WaitForRecipientAsync("a@a.example");
                SmtpTransaction domainB = await server.WaitForRecipientAsync("d@b.example");

                Assert.Equal(new string[] { "a@a.example", "c@a.example" }, domainA.Recipients);
                Assert.Contains("To:", domainA.Data);
                Assert.Contains("a@a.example", domainA.Data);
                Assert.Contains("b@b.example", domainA.Data);
                Assert.Contains("c@a.example", domainA.Data);
                Assert.DoesNotContain("d@b.example", domainA.Data);

                Assert.Contains("b@b.example", domainB.Recipients);
                Assert.Contains("d@b.example", domainB.Recipients);
                Assert.DoesNotContain("a@a.example", domainB.Recipients);
                Assert.Contains("a@a.example", domainB.Data);
                Assert.DoesNotContain("Bcc:", domainB.Data);
            }
        }

        static List<string> ReadPass(MailAddressCollection addresses)
        {
            List<string> values = new List<string>();

            foreach (MailAddress address in addresses)
                values.Add(address.Address);

            return values;
        }

        static List<string> ReadHeaderPass(MailAddressCollection addresses)
        {
            if (addresses.Count == 0)
                return new List<string>();

            return ReadPass(addresses);
        }

        sealed class LocalMxClient : IDnsClient
        {
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord mx = new DnsResourceRecord(question.Name, DnsResourceRecordType.MX, DnsClass.IN, 300, new DnsMXRecordData(10, "127.0.0.1"));
                DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, TechnitiumLibrary.Net.Dns.DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, new DnsResourceRecord[] { mx });
                return Task.FromResult(response);
            }
        }

        sealed class SmtpTransaction
        {
            public List<string> Recipients = new List<string>();
            public string Data = "";
        }

        sealed class CaptureSmtpServer : IDisposable
        {
            readonly bool _failFirstConnection;
            readonly List<SmtpTransaction> _transactions = new List<SmtpTransaction>();
            readonly object _gate = new object();
            TcpListener _listener;
            CancellationTokenSource _cancel;
            int _accepted;

            public CaptureSmtpServer(bool failFirstConnection)
            {
                _failFirstConnection = failFirstConnection;
            }

            public int Port
            { get { return ((IPEndPoint)_listener.LocalEndpoint).Port; } }

            public void Start()
            {
                _listener = new TcpListener(IPAddress.Loopback, 0);
                _listener.Start();
                _cancel = new CancellationTokenSource();
                Task.Run(() => AcceptLoop(_cancel.Token));
            }

            public async Task<SmtpTransaction> WaitForRecipientAsync(string recipient)
            {
                DateTime deadline = DateTime.UtcNow.AddSeconds(8);

                while (DateTime.UtcNow < deadline)
                {
                    lock (_gate)
                    {
                        foreach (SmtpTransaction transaction in _transactions)
                        {
                            if (transaction.Recipients.Contains(recipient))
                                return transaction;
                        }
                    }

                    await Task.Delay(25);
                }

                throw new TimeoutException("SMTP transaction for " + recipient + " was not captured.");
            }

            async Task AcceptLoop(CancellationToken cancellationToken)
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    TcpClient client;

                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(cancellationToken);
                    }
                    catch
                    {
                        return;
                    }

                    int accepted = Interlocked.Increment(ref _accepted);

                    if (_failFirstConnection && (accepted == 1))
                    {
                        client.Dispose();
                        continue;
                    }

                    _ = Task.Run(() => ReadSession(client));
                }
            }

            async Task ReadSession(TcpClient client)
            {
                using (client)
                using (NetworkStream stream = client.GetStream())
                {
                    try
                    {
                        await WriteLine(stream, "220 localhost ESMTP");
                        SmtpTransaction current = null;
                        StringBuilder data = null;

                        while (true)
                        {
                            string line = await ReadLine(stream);
                            if (line == null)
                                return;

                            if (data != null)
                            {
                                if (line == ".")
                                {
                                    current.Data = data.ToString();
                                    lock (_gate)
                                        _transactions.Add(current);

                                    current = null;
                                    data = null;
                                    await WriteLine(stream, "250 OK");
                                }
                                else
                                {
                                    data.AppendLine(line);
                                }

                                continue;
                            }

                            if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase) || line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                            {
                                await WriteLine(stream, "250 localhost");
                            }
                            else if (line.StartsWith("MAIL FROM", StringComparison.OrdinalIgnoreCase))
                            {
                                current = new SmtpTransaction();
                                await WriteLine(stream, "250 OK");
                            }
                            else if (line.StartsWith("RCPT TO", StringComparison.OrdinalIgnoreCase))
                            {
                                if (current == null)
                                    current = new SmtpTransaction();

                                current.Recipients.Add(AddressInBrackets(line));
                                await WriteLine(stream, "250 OK");
                            }
                            else if (line.StartsWith("DATA", StringComparison.OrdinalIgnoreCase))
                            {
                                if (current == null)
                                    current = new SmtpTransaction();

                                data = new StringBuilder();
                                await WriteLine(stream, "354 Start");
                            }
                            else if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase))
                            {
                                await WriteLine(stream, "221 Bye");
                                return;
                            }
                            else
                            {
                                await WriteLine(stream, "250 OK");
                            }
                        }
                    }
                    catch (IOException)
                    { }
                }
            }

            static string AddressInBrackets(string line)
            {
                int start = line.IndexOf('<');
                int end = line.IndexOf('>');

                if ((start >= 0) && (end > start))
                    return line.Substring(start + 1, end - start - 1);

                return line;
            }

            static async Task WriteLine(NetworkStream stream, string line)
            {
                byte[] bytes = Encoding.ASCII.GetBytes(line + "\r\n");
                await stream.WriteAsync(bytes);
                await stream.FlushAsync();
            }

            static async Task<string> ReadLine(NetworkStream stream)
            {
                using (MemoryStream buffer = new MemoryStream())
                {
                    byte[] one = new byte[1];

                    while (true)
                    {
                        int read = await stream.ReadAsync(one);

                        if (read < 1)
                            return buffer.Length == 0 ? null : Encoding.ASCII.GetString(buffer.ToArray());

                        if (one[0] == (byte)'\n')
                        {
                            string line = Encoding.ASCII.GetString(buffer.ToArray());
                            return line.TrimEnd('\r');
                        }

                        buffer.WriteByte(one[0]);
                    }
                }
            }

            public void Dispose()
            {
                try
                {
                    _cancel?.Cancel();
                }
                catch
                { }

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
