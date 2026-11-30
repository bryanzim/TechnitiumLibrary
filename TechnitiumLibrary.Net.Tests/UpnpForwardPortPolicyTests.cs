using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpForwardPortPolicyTests
    {
        [Fact]
        public void DecidePortForwardStillRefusesForeignMappingsWithoutForce()
        {
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Refuse, InternetGatewayDevice.DecidePortForward(true, false, true, 0, 0, false));
            Assert.Equal(InternetGatewayDevice.PortForwardDecision.Replace, InternetGatewayDevice.DecidePortForward(true, false, true, 0, 0, true));
        }
    }
}
