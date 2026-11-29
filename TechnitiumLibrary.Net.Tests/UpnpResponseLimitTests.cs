using System.IO;
using System.Text;
using TechnitiumLibrary.Net.UPnP;
using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpResponseLimitTests
    {
        [Fact]
        public void ResponsesAreCappedAtTwoMegabytes()
        {
            Assert.Equal(2 * 1024 * 1024, InternetGatewayDevice.MaxResponseLength);
        }

        [Fact]
        public void AnOversizedResponseBodyIsRejected()
        {
            using (MemoryStream source = new MemoryStream(Encoding.ASCII.GetBytes(new string('a', 64))))
            using (MemoryStream destination = new MemoryStream())
            {
                Assert.Throws<InternetGatewayDeviceException>(() => InternetGatewayDevice.CopyResponseBody(source, destination, 32));
            }
        }

        [Fact]
        public void ABoundedResponseBodyIsCopied()
        {
            byte[] payload = Encoding.ASCII.GetBytes("upnp-ok");

            using (MemoryStream source = new MemoryStream(payload))
            using (MemoryStream destination = new MemoryStream())
            {
                InternetGatewayDevice.CopyResponseBody(source, destination, 1024);
                Assert.Equal(payload, destination.ToArray());
            }
        }
    }
}
