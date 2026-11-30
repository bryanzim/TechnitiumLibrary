using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class LoadBalancingConnectBoundsTests
    {
        private sealed class ScriptedManager : IProxyServerConnectionManager
        {
            private readonly Func<IPEndPoint, CancellationToken, Task<Socket>> _connect;
            public readonly List<IPEndPoint> Attempts = new List<IPEndPoint>();

            public ScriptedManager(Func<IPEndPoint, CancellationToken, Task<Socket>> connect)
            {
                _connect = connect;
            }

            public bool ResolvesDestinationsLocally
            { get { return true; } }

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default)
            {
                IPEndPoint ip = (IPEndPoint)remoteEP;
                lock (Attempts)
                    Attempts.Add(ip);

                return _connect(ip, cancellationToken);
            }

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family) => throw new NotSupportedException();

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new NotSupportedException();
        }

        private sealed class RemoteManager : IProxyServerConnectionManager
        {
            public bool ResolvesDestinationsLocally
            { get { return false; } }

            public Task<Socket> ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken = default) => throw new NotSupportedException();

            public Task<IProxyServerBindHandler> GetBindHandlerAsync(AddressFamily family) => throw new NotSupportedException();

            public Task<IProxyServerUdpAssociateHandler> GetUdpAssociateHandlerAsync(EndPoint localEP) => throw new NotSupportedException();
        }

        private static LoadBalancingProxyServerConnectionManager CreateMixed(ScriptedManager local, int answers)
        {
            LoadBalancingProxyServerConnectionManager lb = new LoadBalancingProxyServerConnectionManager(
                new IProxyServerConnectionManager[] { local },
                new IProxyServerConnectionManager[] { new RemoteManager() },
                new EndPoint[] { new IPEndPoint(IPAddress.Loopback, 1) },
                redundancyOnly: true);

            IPAddress[] addresses = new IPAddress[answers];
            for (int i = 0; i < answers; i++)
                addresses[i] = IPAddress.Parse("93.184.216." + (i + 1));

            lb.ResolveHostAsync = (host, ct) => Task.FromResult(addresses);
            lb.IsLocalInterfaceAddress = address => false;

            return lb;
        }

        private static Task<Socket> Refuse(IPEndPoint ep, CancellationToken ct)
        {
            return Task.FromException<Socket>(new SocketException((int)SocketError.ConnectionRefused));
        }

        [Fact]
        public async Task OnlyTheFirstCandidatesAreTried()
        {
            ScriptedManager local = new ScriptedManager(Refuse);
            using var lb = CreateMixed(local, answers: 10);

            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("many.example.com", 443)));

            Assert.Equal(SocketError.ConnectionRefused, ex.SocketErrorCode);
            lock (local.Attempts)
            {
                Assert.Equal(3, local.Attempts.Count);
                Assert.Equal(IPAddress.Parse("93.184.216.1"), local.Attempts[0].Address);
                Assert.Equal(IPAddress.Parse("93.184.216.3"), local.Attempts[2].Address);
            }
        }

        [Fact]
        public async Task CandidateCapIsConfigurable()
        {
            ScriptedManager local = new ScriptedManager(Refuse);
            using var lb = CreateMixed(local, answers: 10);
            lb.MaxConnectCandidates = 1;

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("many.example.com", 443)));

            lock (local.Attempts)
                Assert.Single(local.Attempts);
        }

        [Fact]
        public async Task LaterCandidateWithinTheCapStillConnects()
        {
            ScriptedManager local = new ScriptedManager((ep, ct) =>
            {
                if (ep.Address.Equals(IPAddress.Parse("93.184.216.3")))
                    return Task.FromResult(new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp));

                return Refuse(ep, ct);
            });
            using var lb = CreateMixed(local, answers: 10);

            using Socket socket = await lb.ConnectAsync(new DomainEndPoint("many.example.com", 443));

            lock (local.Attempts)
                Assert.Equal(3, local.Attempts.Count);
        }

        [Fact]
        public async Task CandidateBeyondTheCapIsNotTried()
        {
            ScriptedManager local = new ScriptedManager((ep, ct) =>
            {
                if (ep.Address.Equals(IPAddress.Parse("93.184.216.4")))
                    return Task.FromResult(new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp));

                return Refuse(ep, ct);
            });
            using var lb = CreateMixed(local, answers: 10);

            await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("many.example.com", 443)));

            lock (local.Attempts)
                Assert.DoesNotContain(local.Attempts, ep => ep.Address.Equals(IPAddress.Parse("93.184.216.4")));
        }

        [Fact]
        public async Task OverallDeadlineStopsAHangingConnectLoop()
        {
            ScriptedManager local = new ScriptedManager(async (ep, ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct); //black hole: only the token ends it
                return null!;
            });
            using var lb = CreateMixed(local, answers: 3);
            lb.ConnectDeadlineMilliseconds = 200;

            Stopwatch sw = Stopwatch.StartNew();
            SocketException ex = await Assert.ThrowsAsync<SocketException>(() => lb.ConnectAsync(new DomainEndPoint("blackhole.example.com", 443)));
            sw.Stop();

            Assert.Equal(SocketError.TimedOut, ex.SocketErrorCode);
            Assert.True(sw.ElapsedMilliseconds < 5000);
            lock (local.Attempts)
                Assert.Single(local.Attempts); //the deadline is shared, not per attempt
        }

        [Fact]
        public async Task CallerCancellationStillSurfacesAsCancellation()
        {
            ScriptedManager local = new ScriptedManager(async (ep, ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return null!;
            });
            using var lb = CreateMixed(local, answers: 3);
            using CancellationTokenSource cts = new CancellationTokenSource(100);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lb.ConnectAsync(new DomainEndPoint("blackhole.example.com", 443), cts.Token));
        }
    }
}
