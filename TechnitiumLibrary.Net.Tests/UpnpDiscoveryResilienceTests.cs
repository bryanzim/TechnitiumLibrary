using System;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpDiscoveryResilienceTests
    {
        [Theory]
        [InlineData(SocketError.MessageSize, true)]
        [InlineData(SocketError.ConnectionReset, true)]
        [InlineData(SocketError.TimedOut, false)]
        [InlineData(SocketError.Shutdown, false)]
        [InlineData(SocketError.OperationAborted, false)]
        [InlineData(SocketError.NetworkDown, false)]
        public void OnlyOversizedDatagramsAndConnectionResetsAreSkippedWhileReceiving(SocketError error, bool ignorable)
        {
            Assert.Equal(ignorable, InternetGatewayDevice.IsIgnorableReceiveError(error));
        }

        [Fact]
        public void SkippedReceiveErrorsAreBounded()
        {
            Assert.InRange(InternetGatewayDevice.MaxIgnoredReceiveErrors, 1, 1000);
        }

        [Fact]
        public void ADeadlineCancelledRequestFailsAsAnInternetGatewayDeviceException()
        {
            using CancellationTokenSource cts = new CancellationTokenSource();
            cts.Cancel();

            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.Send(HttpMethod.Get, new Uri("http://192.168.1.1/desc.xml"), null, null, null, cts.Token));
        }

        [Fact]
        public void ADeadlineCancelledBodyReadFailsAsAnInternetGatewayDeviceException()
        {
            using CancellationTokenSource cts = new CancellationTokenSource();
            cts.Cancel();

            using MemoryStream source = new MemoryStream(new byte[100]);
            using MemoryStream destination = new MemoryStream();

            Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.CopyResponseBody(source, destination, 1024, 30000, cts.Token));
        }

        [Fact]
        public void BodyReadsWithoutACancelledTokenStillComplete()
        {
            using CancellationTokenSource cts = new CancellationTokenSource();
            using MemoryStream source = new MemoryStream(new byte[100]);
            using MemoryStream destination = new MemoryStream();

            InternetGatewayDevice.CopyResponseBody(source, destination, 1024, 30000, cts.Token);

            Assert.Equal(100, destination.Length);
        }
    }
}
