using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class DnsClientSignedRequestRetryTests
    {
        sealed class SeenRequest
        {
            public ushort Identifier;
            public bool HasEdns;
            public bool HasEcs;
            public bool IsSigned;
        }

        sealed class FakeServer : IDisposable
        {
            readonly UdpClient _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            readonly CancellationTokenSource _cts = new CancellationTokenSource();
            readonly DnsResponseCode _rcode;
            readonly Task _loop;

            public readonly List<SeenRequest> Requests = new List<SeenRequest>();

            public FakeServer(DnsResponseCode rcode)
            {
                _rcode = rcode;
                _loop = Task.Run(Loop);
            }

            public IPEndPoint EndPoint
            { get { return (IPEndPoint)_udp.Client.LocalEndPoint; } }

            async Task Loop()
            {
                try
                {
                    while (!_cts.IsCancellationRequested)
                    {
                        UdpReceiveResult received = await _udp.ReceiveAsync(_cts.Token);
                        DnsDatagram request = DnsWire.Read(received.Buffer);

                        lock (Requests)
                        {
                            Requests.Add(new SeenRequest()
                            {
                                Identifier = request.Identifier,
                                HasEdns = request.EDNS is not null,
                                HasEcs = request.GetEDnsClientSubnetOption(true) is not null,
                                IsSigned = request.IsSigned
                            });
                        }

                        DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, false, _rcode, request.Question);
                        byte[] wire = DnsWire.Write(response);
                        await _udp.SendAsync(wire, wire.Length, received.RemoteEndPoint);
                    }
                }
                catch (OperationCanceledException)
                { }
                catch (ObjectDisposedException)
                { }
            }

            public SeenRequest[] Snapshot()
            {
                lock (Requests)
                    return Requests.ToArray();
            }

            public void Dispose()
            {
                _cts.Cancel();
                _udp.Dispose();
            }
        }

        static TsigKey Key()
        {
            return new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
        }

        static DnsDatagram Request(bool withEcs, bool sign)
        {
            List<EDnsOption> options = new List<EDnsOption>();

            if (withEcs)
                options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(new NetworkAddress(IPAddress.Parse("192.0.2.0"), 24)));

            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)], null, null, null, 1232, EDnsHeaderFlags.None, options);

            return sign ? request.SignRequest(Key(), 300) : request;
        }

        static async Task<SeenRequest[]> Run(DnsResponseCode rcode, bool withEcs, bool sign)
        {
            using (FakeServer server = new FakeServer(rcode))
            {
                DnsClient client = new DnsClient(server.EndPoint)
                {
                    Retries = 1,
                    Timeout = 1000
                };

                DnsDatagram response = await client.RawResolveAsync(Request(withEcs, sign)).WaitAsync(TimeSpan.FromSeconds(15));
                Assert.Equal(rcode, response.RCODE);

                return server.Snapshot();
            }
        }

        [Fact]
        public async Task UnsignedFormErrIsRetriedWithoutEdns()
        {
            SeenRequest[] seen = await Run(DnsResponseCode.FormatError, withEcs: false, sign: false);

            Assert.Equal(2, seen.Length);
            Assert.True(seen[0].HasEdns);
            Assert.False(seen[1].HasEdns);
        }

        [Fact]
        public async Task SignedFormErrIsNotRetriedWithoutEdns()
        {
            SeenRequest[] seen = await Run(DnsResponseCode.FormatError, withEcs: false, sign: true);

            Assert.Single(seen);
            Assert.True(seen[0].IsSigned);
            Assert.True(seen[0].HasEdns);
            Assert.Equal(0x1234, seen[0].Identifier); // RFC 8945 §4.3: signed message ID must not be remapped
        }

        [Fact]
        public async Task SignedQueryKeepsItsMessageIdentifier()
        {
            SeenRequest[] seen = await Run(DnsResponseCode.NoError, withEcs: false, sign: true);

            Assert.Single(seen);
            Assert.True(seen[0].IsSigned);
            Assert.Equal(0x1234, seen[0].Identifier);
        }

        [Fact]
        public async Task UnsignedRefusedWithEcsIsRetriedWithoutEcs()
        {
            SeenRequest[] seen = await Run(DnsResponseCode.Refused, withEcs: true, sign: false);

            Assert.Equal(2, seen.Length);
            Assert.True(seen[0].HasEcs);
            Assert.False(seen[1].HasEcs);
        }

        [Fact]
        public async Task SignedRefusedWithEcsIsNotRetriedWithoutEcs()
        {
            SeenRequest[] seen = await Run(DnsResponseCode.Refused, withEcs: true, sign: true);

            Assert.Single(seen);
            Assert.True(seen[0].IsSigned);
            Assert.True(seen[0].HasEcs);
        }

        [Fact]
        public void OnlyUnsignedRequestsMayBeAlteredForRetry()
        {
            Assert.True(DnsClient.CanStripEdnsForRetry(Request(withEcs: true, sign: false)));
            Assert.False(DnsClient.CanStripEdnsForRetry(Request(withEcs: true, sign: true)));
        }

        [Fact]
        public void ShouldRetryWithoutEdnsHonoursTheSignedFlag()
        {
            Assert.True(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.FormatError, true, false, false));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.FormatError, true, false, true));
            Assert.False(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.BADVERS, true, false, true));
            Assert.True(DnsClient.ShouldRetryWithoutEdns(DnsResponseCode.BADVERS, true, false));
        }
    }
}
