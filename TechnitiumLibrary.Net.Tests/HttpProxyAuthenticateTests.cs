using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class HttpProxyAuthenticateTests
    {
        [Fact]
        public async Task A407ResponseIncludesProxyAuthenticate()
        {
            using (HttpProxyServer proxy = new HttpProxyServer(null, new RejectAuthentication()))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"));

                byte[] buffer = new byte[2048];
                int total = 0;

                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer, total, buffer.Length - total);
                    if (read < 1)
                        break;

                    total += read;

                    if (Encoding.ASCII.GetString(buffer, 0, total).Contains("</h1>"))
                        break;
                }

                string response = Encoding.ASCII.GetString(buffer, 0, total);
                Assert.Contains("407 Proxy Authentication Required", response);
                Assert.Contains("Proxy-Authenticate: Basic realm=\"Proxy\"", response);
            }
        }

        [Fact]
        public async Task AnUnsupportedSchemeAlsoChallengesAgain()
        {
            using (HttpProxyServer proxy = new HttpProxyServer(null, new RejectAuthentication()))
            using (TcpClient client = new TcpClient(IPAddress.Loopback.ToString(), proxy.LocalEndPoint.Port))
            using (NetworkStream stream = client.GetStream())
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Bearer token\r\n\r\n"));

                byte[] buffer = new byte[2048];
                int total = 0;

                while (total < buffer.Length)
                {
                    int read = await stream.ReadAsync(buffer, total, buffer.Length - total);
                    if (read < 1)
                        break;

                    total += read;

                    if (Encoding.ASCII.GetString(buffer, 0, total).Contains("</h1>"))
                        break;
                }

                string response = Encoding.ASCII.GetString(buffer, 0, total);
                Assert.Contains("407", response);
                Assert.Contains("Proxy-Authenticate: Basic realm=\"Proxy\"", response);
            }
        }

        sealed class RejectAuthentication : IProxyServerAuthenticationManager
        {
            public bool Authenticate(string username, string password)
            {
                return false;
            }
        }
    }
}
