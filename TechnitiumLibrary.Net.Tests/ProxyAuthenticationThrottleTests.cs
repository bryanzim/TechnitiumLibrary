using System;
using System.Diagnostics;
using System.Net;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ProxyAuthenticationThrottleTests
    {
        [Fact]
        public void SuccessfulAuthenticationClearsFailureState()
        {
            CountingAuth inner = new CountingAuth(succeedAfterFailures: 1);
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, minDelay: TimeSpan.Zero, maxDelay: TimeSpan.Zero);
            IPAddress client = IPAddress.Parse("203.0.113.9");

            Assert.False(throttle.Authenticate("u", "bad", client));
            Assert.True(throttle.Authenticate("u", "good", client));
            Assert.Equal(2, inner.Calls);
        }

        [Fact]
        public void RepeatedFailuresDelaySubsequentAttempts()
        {
            AlwaysFailAuth inner = new AlwaysFailAuth();
            ProxyAuthenticationThrottle throttle = new ProxyAuthenticationThrottle(inner, minDelay: TimeSpan.FromMilliseconds(50), maxDelay: TimeSpan.FromMilliseconds(50));
            IPAddress client = IPAddress.Parse("198.51.100.7");

            Assert.False(throttle.Authenticate("u", "bad", client));

            Stopwatch watch = Stopwatch.StartNew();
            Assert.False(throttle.Authenticate("u", "bad", client));
            watch.Stop();

            Assert.True(watch.ElapsedMilliseconds >= 40, "elapsed " + watch.ElapsedMilliseconds);
        }

        [Fact]
        public void DefaultAuthenticateStillWorksWithoutClientAddress()
        {
            IProxyServerAuthenticationManager auth = new AlwaysOkAuth();
            Assert.True(auth.Authenticate("a", "b"));
            Assert.True(auth.Authenticate("a", "b", null));
        }

        sealed class AlwaysFailAuth : IProxyServerAuthenticationManager
        {
            public bool Authenticate(string username, string password) => false;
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
