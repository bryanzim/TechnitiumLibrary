using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3ListTests
    {
        [Fact]
        public async Task ListStopsWhenTheServerClosesTheListing()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                    {
                        await writer.WriteLineAsync("+OK POP3");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", false, false, false))
                {
                    pop.Connect();
                    Assert.Throws<EndOfStreamException>(() => pop.LIST());
                }

                await server;
            }
        }

        [Theory]
        [InlineData("+OK", true)]
        [InlineData("+OK ", true)]
        [InlineData("+OK 2 1024", true)]
        [InlineData("+OK\tno", false)]
        [InlineData("+ok", false)]
        [InlineData("+OKAY", false)]
        [InlineData("-ERR", false)]
        [InlineData("-ERR denied", false)]
        [InlineData("ready", false)]
        [InlineData("", false)]
        [InlineData(null, false)]
        public void IsPop3OkRequiresTheStatusToken(string response, bool ok)
        {
            Assert.Equal(ok, Pop3Client.IsPop3Ok(response));
        }

        [Theory]
        [InlineData("-ERR", true)]
        [InlineData("-ERR ", true)]
        [InlineData("-ERR denied", true)]
        [InlineData("-ERR\tno", false)]
        [InlineData("-error", false)]
        [InlineData("-ERRdenied", false)]
        [InlineData("+OK", false)]
        [InlineData("ready", false)]
        [InlineData("", false)]
        [InlineData(null, false)]
        public void IsPop3ErrorRequiresTheStatusToken(string response, bool error)
        {
            Assert.Equal(error, Pop3Client.IsPop3Error(response));
        }

        [Fact]
        public async Task ConnectRejectsAGreetingThatIsNotOk()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    {
                        await writer.WriteLineAsync("ready");
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", false, false, false))
                {
                    Pop3Exception ex = Assert.Throws<Pop3Exception>(() => pop.Connect());
                    Assert.Equal("Server returned an unexpected response.", ex.Message);
                }

                await server;
            }
        }

        [Fact]
        public async Task ConnectKeepsTheTextFromAnErrorGreeting()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    {
                        await writer.WriteLineAsync("-ERR mailbox locked");
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "pass", false, false, false))
                {
                    Pop3Exception ex = Assert.Throws<Pop3Exception>(() => pop.Connect());
                    Assert.Equal("Server returned: mailbox locked", ex.Message);
                }

                await server;
            }
        }

        [Fact]
        public async Task PasswordBytesAboveAsciiAreSentInLatin1()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<string> server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.Latin1) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.Latin1))
                    {
                        await writer.WriteLineAsync("+OK POP3");
                        string user = await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        string pass = await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        return user + "\n" + pass;
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "p\u00E9", false, false, false))
                {
                    pop.Connect();
                }

                Assert.Equal("USER user\nPASS p\u00E9", await server);
            }
        }

        [Theory]
        [InlineData("+OK POP3 ready <123.456@host>", "<123.456@host>")]
        [InlineData("+OK POP3 ready <123.456@host> extra > text", "<123.456@host>")]
        [InlineData("+OK <first> <second>", null)] // missing '@' is not a valid APOP msg-id
        [InlineData("+OK > before <ts@host> after", "<ts@host>")]
        [InlineData("+OK <>", null)]
        [InlineData("+OK POP3 ready", null)]
        [InlineData("+OK <unterminated", null)]
        [InlineData("+OK only > here", null)]
        [InlineData("", null)]
        [InlineData(null, null)]
        public void ApopTimestampIsTheFirstBracketPair(string banner, string timestamp)
        {
            Assert.Equal(timestamp, Pop3Client.ExtractApopTimestamp(banner));
        }

        [Fact]
        public async Task ConnectRejectsApopWhenTheGreetingHasNoTimestamp()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    {
                        await writer.WriteLineAsync("+OK POP3 ready");
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", "secret", false, false, true) { AllowApopWithoutTlsForTests = true })
                {
                    Pop3Exception ex = Assert.Throws<Pop3Exception>(() => pop.Connect());
                    Assert.Equal("Server greeting did not include an APOP timestamp.", ex.Message);
                }

                await server;
            }
        }

        [Fact]
        public async Task ApopDigestUsesTheFirstTimestampPair()
        {
            string timestamp = "<ts@host>";
            string password = "secret";
            string digest = Convert.ToHexString(MD5.HashData(Encoding.Latin1.GetBytes(timestamp + password))).ToLowerInvariant();

            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                Task<string> server = Task.Run(async () =>
                {
                    using (TcpClient client = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = client.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.Latin1) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.Latin1))
                    {
                        await writer.WriteLineAsync("+OK ready <ts@host> trail>");
                        string command = await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        return command;
                    }
                });

                using (Pop3Client pop = new Pop3Client(IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, "user", password, false, false, true) { AllowApopWithoutTlsForTests = true })
                {
                    pop.Connect();
                }

                Assert.Equal("APOP user " + digest, await server);
            }
        }
    }
}
