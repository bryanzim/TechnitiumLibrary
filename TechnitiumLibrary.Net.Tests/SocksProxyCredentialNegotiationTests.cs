using System.Net;
using System.Reflection;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SocksProxyCredentialNegotiationTests
    {
        [Fact]
        public void CredentialConfiguredOffersOnlyUsernamePassword()
        {
            SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080), new NetworkCredential("user", "pass"));
            FieldInfo field = typeof(SocksProxy).GetField("_negotiationRequest", BindingFlags.Instance | BindingFlags.NonPublic)!;
            object negotiation = field.GetValue(proxy)!;
            PropertyInfo methodsProperty = negotiation.GetType().GetProperty("Methods")!;
            SocksProxyAuthenticationMethod[] methods = (SocksProxyAuthenticationMethod[])methodsProperty.GetValue(negotiation)!;

            Assert.Equal(new[] { SocksProxyAuthenticationMethod.UsernamePassword }, methods);
        }

        [Fact]
        public void WithoutCredentialsOffersNoAuthentication()
        {
            SocksProxy proxy = new SocksProxy(new IPEndPoint(IPAddress.Loopback, 1080));
            FieldInfo field = typeof(SocksProxy).GetField("_negotiationRequest", BindingFlags.Instance | BindingFlags.NonPublic)!;
            object negotiation = field.GetValue(proxy)!;
            PropertyInfo methodsProperty = negotiation.GetType().GetProperty("Methods")!;
            SocksProxyAuthenticationMethod[] methods = (SocksProxyAuthenticationMethod[])methodsProperty.GetValue(negotiation)!;

            Assert.Equal(new[] { SocksProxyAuthenticationMethod.NoAuthenticationRequired }, methods);
        }
    }
}
