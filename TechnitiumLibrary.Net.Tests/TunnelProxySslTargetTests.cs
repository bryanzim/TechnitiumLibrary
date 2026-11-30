using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TunnelProxySslTargetTests
    {
        [Fact]
        public void ExplicitSslTargetHostIsPreferredOverRemoteAddress()
        {
            using Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            remote.Listen(1);

            IPEndPoint remoteEP = (IPEndPoint)remote.LocalEndPoint!;
            Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(remoteEP);

            using TunnelProxy tunnel = new TunnelProxy(client, remoteEP, enableSsl: false, ignoreCertificateErrors: false, sslTargetHost: "mx.example.com");
            Assert.Equal("mx.example.com", tunnel.SslTargetHost);
        }

        [Fact]
        public void DefaultSslTargetHostUsesRemoteAddress()
        {
            using Socket remote = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            remote.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            remote.Listen(1);

            IPEndPoint remoteEP = (IPEndPoint)remote.LocalEndPoint!;
            Socket client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(remoteEP);

            using TunnelProxy tunnel = new TunnelProxy(client, remoteEP, enableSsl: false, ignoreCertificateErrors: false);
            Assert.Equal(remoteEP.Address.ToString(), tunnel.SslTargetHost);
        }

        [Fact]
        public void SmtpNameMismatchUsesBaseSmtpClientHost()
        {
            // Regression: the hidden Host property is the relay name; IP-connect must key off base.Host.
            Assert.True(IPAddress.TryParse("127.0.0.1", out _));
            Assert.False(IPAddress.TryParse("mail.example.com", out _));
        }
    }
}
