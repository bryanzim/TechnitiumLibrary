using TechnitiumLibrary.Net.UPnP.Networking;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class UpnpHttpClientTests
    {
        [Fact]
        public void CreateHandlerDisablesTheSystemProxy()
        {
            using (var handler = InternetGatewayDevice.CreateHandler())
            {
                Assert.False(handler.UseProxy);
            }
        }
    }
}
