using System;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyAuthenticationThrottleTests
    {
        [Fact]
        public async Task SuccessfulAuthenticationHalvesFailureScore()
        {
            CountingAuth inner = new CountingAuth(succeedAfterFailures: 1);
            // Zero delays so the success path is not racing a 1ms penalty window.
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, minDelay: TimeSpan.Zero, maxDelay: TimeSpan.Zero);
            IPAddress client = IPAddress.Parse("203.0.113.9");

            Assert.False(await throttle.AuthenticateAsync("u", "bad", client));
            Assert.True(await throttle.AuthenticateAsync("u", "good", client));
            Assert.Equal(2, inner.Calls);
        }

        [Fact]
        public async Task RepeatedFailuresRejectWithoutSleepingWhileBlocked()
        {
            AlwaysFailAuth inner = new AlwaysFailAuth();
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, minDelay: TimeSpan.FromSeconds(5), maxDelay: TimeSpan.FromSeconds(5));
            IPAddress client = IPAddress.Parse("198.51.100.7");

            Assert.False(await throttle.AuthenticateAsync("u", "bad", client));
            Assert.Equal(1, inner.Calls);

            // Second attempt is inside the penalty window and must fail closed without calling the inner manager.
            Assert.False(await throttle.AuthenticateAsync("u", "bad", client));
            Assert.Equal(1, inner.Calls);
        }

        [Fact]
        public void Ipv6ClientsAreGroupedBySlash64()
        {
            IPAddress a = IPAddress.Parse("2001:db8:1:2::1");
            IPAddress b = IPAddress.Parse("2001:db8:1:2::99");
            IPAddress c = IPAddress.Parse("2001:db8:1:3::1");

            Assert.Equal(ProxyAuthenticationThrottle.ClientKey(a), ProxyAuthenticationThrottle.ClientKey(b));
            Assert.NotEqual(ProxyAuthenticationThrottle.ClientKey(a), ProxyAuthenticationThrottle.ClientKey(c));
        }

        [Fact]
        public async Task DefaultAuthenticateStillWorksWithoutClientAddress()
        {
            IProxyServerAuthenticationManager auth = new AlwaysOkAuth();
            Assert.True(auth.Authenticate("a", "b"));
            Assert.True(await auth.AuthenticateAsync("a", "b", null));
        }

        [Fact]
        public async Task TrimDoesNotDisposeLiveGatesOrThrowUnderSourceChurn()
        {
            AlwaysOkAuth inner = new AlwaysOkAuth();
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, maxTrackedClients: 8, minDelay: TimeSpan.FromMilliseconds(1), maxDelay: TimeSpan.FromMilliseconds(1));

            for (int i = 0; i < 200; i++)
            {
                IPAddress client = new IPAddress(new byte[] { 203, 0, (byte)(i >> 8), (byte)i });
                Assert.True(await throttle.AuthenticateAsync("u", "p", client));
            }
        }

        [Fact]
        public async Task GlobalFailureBudgetBlocksAcrossSources()
        {
            ProxyAuthenticationThrottle.ResetGlobalFailureBudgetForTests();
            AlwaysFailAuth inner = new AlwaysFailAuth();
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, minDelay: TimeSpan.Zero, maxDelay: TimeSpan.Zero);

            for (int i = 0; i < ProxyAuthenticationThrottle.MaxGlobalFailuresPerSecond; i++)
            {
                IPAddress client = new IPAddress(new byte[] { 198, 51, (byte)(i >> 8), (byte)i });
                Assert.False(await throttle.AuthenticateAsync("u", "bad", client));
            }

            int callsAtBudget = inner.Calls;
            Assert.Equal(ProxyAuthenticationThrottle.MaxGlobalFailuresPerSecond, callsAtBudget);

            // Next source is rejected by the process-wide budget without calling the inner manager.
            Assert.False(await throttle.AuthenticateAsync("u", "bad", IPAddress.Parse("203.0.113.50")));
            Assert.Equal(callsAtBudget, inner.Calls);
            ProxyAuthenticationThrottle.ResetGlobalFailureBudgetForTests();
        }

        sealed class AlwaysFailAuth : IProxyServerAuthenticationManager
        {
            public int Calls { get; private set; }

            public bool Authenticate(string username, string password)
            {
                Calls++;
                return false;
            }
        }

        sealed class AlwaysOkAuth : IProxyServerAuthenticationManager
        {
            public bool Authenticate(string username, string password) => true;
        }

        sealed class CountingAuth : IProxyServerAuthenticationManager
        {
            readonly int _succeedAfterFailures;
            int _failures;

            public CountingAuth(int succeedAfterFailures)
            {
                _succeedAfterFailures = succeedAfterFailures;
            }

            public int Calls { get; private set; }

            public bool Authenticate(string username, string password)
            {
                Calls++;
                if (_failures < _succeedAfterFailures)
                {
                    _failures++;
                    return false;
                }

                return password == "good";
            }
        }
    }
}
