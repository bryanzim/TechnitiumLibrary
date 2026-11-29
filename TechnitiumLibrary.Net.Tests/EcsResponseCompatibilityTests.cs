using System.Net;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class EcsResponseCompatibilityTests
    {
        [Fact]
        public void AnExactSourceMatchIsCompatible()
        {
            EDnsClientSubnetOptionData request = new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("192.0.2.10"));
            EDnsClientSubnetOptionData response = new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse("192.0.2.0"));

            Assert.True(DnsClientConnection.IsCompatibleEcsResponse(request, response));
        }

        [Fact]
        public void AShorterMatchingSourcePrefixIsCompatible()
        {
            EDnsClientSubnetOptionData request = new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("192.0.2.10"));
            EDnsClientSubnetOptionData response = new EDnsClientSubnetOptionData(16, 16, IPAddress.Parse("192.0.0.0"));

            Assert.True(DnsClientConnection.IsCompatibleEcsResponse(request, response));
        }

        [Fact]
        public void ADifferentSubnetIsNotCompatible()
        {
            EDnsClientSubnetOptionData request = new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("192.0.2.10"));
            EDnsClientSubnetOptionData response = new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse("198.51.100.0"));

            Assert.False(DnsClientConnection.IsCompatibleEcsResponse(request, response));
        }

        [Fact]
        public void ALongerSourcePrefixIsNotCompatible()
        {
            EDnsClientSubnetOptionData request = new EDnsClientSubnetOptionData(16, 0, IPAddress.Parse("192.0.2.10"));
            EDnsClientSubnetOptionData response = new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse("192.0.2.0"));

            Assert.False(DnsClientConnection.IsCompatibleEcsResponse(request, response));
        }
    }
}
