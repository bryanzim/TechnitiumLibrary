using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Mail;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Pop3ApopTlsTests
    {
        [Fact]
        public void ApopIsRefusedWithoutTls()
        {
            Pop3Exception ex = Assert.Throws<Pop3Exception>(() => Pop3Client.EnsureApopAllowed(preferSecureAuth: true, ssl: false));

            Assert.Contains("APOP", ex.Message);
            Assert.Contains("cleartext", ex.Message);
        }

        [Theory]
        [InlineData(true, true)]
        [InlineData(false, true)]
        [InlineData(false, false)]
        public void ApopCheckAllowsTlsAndExplicitCleartextOptOut(bool preferSecureAuth, bool ssl)
        {
            Pop3Client.EnsureApopAllowed(preferSecureAuth, ssl);
        }

        [Fact]
        public void ConnectRefusesApopOverCleartextBeforeOpeningAConnection()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();

                Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "secret", ssl: false, ignoreCertificateErrors: false, preferSecureAuth: true);

                Pop3Exception ex = Assert.Throws<Pop3Exception>(() => client.Connect());

                Assert.Contains("cleartext", ex.Message);
                Assert.False(listener.Pending(), "No connection must be made, so no credentials digest can be elicited.");
            }
        }

        [Fact]
        public async Task ExplicitCleartextOptOutStillUsesUserAndPass()
        {
            using (TcpListener listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();

                Task<string> server = Task.Run(async () =>
                {
                    using (TcpClient accepted = await listener.AcceptTcpClientAsync())
                    using (NetworkStream stream = accepted.GetStream())
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true })
                    using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                    {
                        await writer.WriteLineAsync("+OK POP3 <ts@host>");
                        string first = await reader.ReadLineAsync();
                        await writer.WriteLineAsync("+OK");
                        await reader.ReadLineAsync(); // PASS
                        await writer.WriteLineAsync("+OK");
                        return first;
                    }
                });

                using (Pop3Client client = new Pop3Client("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "user", "secret", false, false, false))
                {
                    await Task.Run(() => client.Connect());
                }

                Assert.Equal("USER user", await server);
            }
        }
    }
}
