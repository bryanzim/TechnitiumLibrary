using System;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SmtpPlaintextAuthAndMxCapTests
    {
        private static int GetClosedTcpPort()
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        [Fact]
        public void CredentialsWithoutTlsAreRefusedUnlessOptedIn()
        {
            NetworkCredential credentials = new NetworkCredential("user", "pass");

            Assert.Throws<InvalidOperationException>(() => SmtpClientEx.EnsureCredentialsAllowed(credentials, tls: false, allowPlaintextAuth: false));
            SmtpClientEx.EnsureCredentialsAllowed(credentials, tls: false, allowPlaintextAuth: true);
            SmtpClientEx.EnsureCredentialsAllowed(credentials, tls: true, allowPlaintextAuth: false);
            SmtpClientEx.EnsureCredentialsAllowed(null, tls: false, allowPlaintextAuth: false);
        }

        [Fact]
        public void AllowPlaintextAuthDefaultsToFalse()
        {
            using (SmtpClientEx smtp = new SmtpClientEx())
                Assert.False(smtp.AllowPlaintextAuth);
        }

        [Fact]
        public async Task RelayWithCredentialsAndNoTlsIsRejectedBeforeAnyConnection()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                listener.Start();
                int accepted = 0;
                Task acceptTask = Task.Run(async delegate
                {
                    try
                    {
                        using (await listener.AcceptTcpClientAsync())
                            Interlocked.Increment(ref accepted);
                    }
                    catch
                    { }
                });

                smtp.Host = "127.0.0.1";
                smtp.Port = ((IPEndPoint)listener.LocalEndpoint).Port;
                smtp.Credentials = new NetworkCredential("user", "pass");
                smtp.Timeout = 2000;

                await Assert.ThrowsAsync<InvalidOperationException>(() => smtp.SendMailAsync(message));

                await Task.Delay(200);
                Assert.Equal(0, Volatile.Read(ref accepted));
            }
        }

        [Fact]
        public async Task RelayWithCredentialsAndOptInProceedsToConnect()
        {
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                smtp.Host = "127.0.0.1";
                smtp.Port = GetClosedTcpPort();
                smtp.Credentials = new NetworkCredential("user", "pass");
                smtp.AllowPlaintextAuth = true;
                smtp.Timeout = 2000;

                await Assert.ThrowsAsync<SmtpException>(() => smtp.SendMailAsync(message));
            }
        }

        [Fact]
        public async Task RelayWithCredentialsAndEnableSslProceedsToConnect()
        {
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                smtp.Host = "127.0.0.1";
                smtp.Port = GetClosedTcpPort();
                smtp.Credentials = new NetworkCredential("user", "pass");
                smtp.EnableSsl = true;
                smtp.Timeout = 2000;

                Exception ex = await Record.ExceptionAsync(() => smtp.SendMailAsync(message));

                Assert.NotNull(ex);
                Assert.IsNotType<InvalidOperationException>(ex);
            }
        }

        [Fact]
        public async Task DirectDeliveryDoesNotApplyTheCredentialRuleBecauseCredentialsAreNotSent()
        {
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                smtp.DnsClient = new MxClient("");
                smtp.DirectDeliveryPort = 1;
                smtp.Credentials = new NetworkCredential("user", "pass");
                smtp.Timeout = 2000;

                SmtpException ex = await Assert.ThrowsAsync<SmtpException>(() => smtp.SendMailAsync(message));
                Assert.Contains("does not accept mail", ex.Message);
            }
        }

        [Fact]
        public async Task OnlyAFewMailExchangersAreTried()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            using (SmtpClientEx smtp = new SmtpClientEx())
            using (MailMessage message = new MailMessage("from@a.example", "user@a.example", "s", "b"))
            {
                listener.Start();
                int accepted = 0;

                _ = Task.Run(async delegate
                {
                    while (true)
                    {
                        try
                        {
                            TcpClient client = await listener.AcceptTcpClientAsync();
                            Interlocked.Increment(ref accepted);
                            client.Dispose(); //drop so the delivery attempt fails
                        }
                        catch
                        {
                            return;
                        }
                    }
                });

                string[] exchanges = new string[SmtpClientEx.MaxMailExchangerAttempts + 4];
                for (int i = 0; i < exchanges.Length; i++)
                    exchanges[i] = "127.0.0.1";

                smtp.DnsClient = new MxClient(exchanges);
                smtp.AllowPrivateMailExchangers = true;
                smtp.DirectDeliveryPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                smtp.Timeout = 3000;

                await Assert.ThrowsAnyAsync<Exception>(() => smtp.SendMailAsync(message));

                await Task.Delay(300);
                Assert.Equal(SmtpClientEx.MaxMailExchangerAttempts, Volatile.Read(ref accepted));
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
    }
}
