using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // 0x20 case randomization must not touch a TSIG-signed request: the signature covers the question name as signed.
    public sealed class DnsClientSignedNameRandomizationTests
    {
        const string Name = "abcdefghijklmnopqrstuvwxyz.example.com";

        sealed class FakeServer : IDisposable
        {
            readonly UdpClient _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            readonly CancellationTokenSource _cts = new CancellationTokenSource();
            readonly Task _loop;

            public readonly List<string> Names = new List<string>();

            public FakeServer()
            {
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

                        lock (Names)
                            Names.Add(request.Question[0].Name);

                        DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, false, DnsResponseCode.NoError, request.Question);
                        byte[] wire = DnsWire.Write(response);
                        await _udp.SendAsync(wire, wire.Length, received.RemoteEndPoint);
                    }
                }
                catch (OperationCanceledException)
                { }
                catch (ObjectDisposedException)
                { }
            }

            public string[] Snapshot()
            {
                lock (Names)
                    return Names.ToArray();
            }

            public void Dispose()
            {
                _cts.Cancel();
                _udp.Dispose();
            }
        }

        static DnsDatagram Request(bool sign)
        {
            DnsDatagram request = new DnsDatagram(0x1234, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(Name, DnsResourceRecordType.A, DnsClass.IN)]);

            return sign ? request.SignRequest(new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256), 300) : request;
        }

        static async Task<string[]> Run(bool sign)
        {
            using (FakeServer server = new FakeServer())
            {
                DnsClient client = new DnsClient(server.EndPoint)
                {
                    Retries = 1,
                    Timeout = 1000,
                    RandomizeName = true
                };

                await client.RawResolveAsync(Request(sign)).WaitAsync(TimeSpan.FromSeconds(15));

                return server.Snapshot();
            }
        }

        [Fact]
        public async Task SignedRequestKeepsTheQuestionNameUntouched()
        {
            string[] seen = await Run(sign: true);

            Assert.Single(seen);
            Assert.Equal(Name, seen[0]);
        }

        [Fact]
        public async Task UnsignedRequestHasTheQuestionNameRandomized()
        {
            string[] seen = await Run(sign: false);

            Assert.Single(seen);
            Assert.Equal(Name, seen[0], ignoreCase: true);
            Assert.NotEqual(Name, seen[0]); //26 letters: all-lowercase by chance is 2^-26
        }

        [Fact]
        public void RandomizationAppliesOnlyToUnsignedRequestsWhenEnabled()
        {
            Assert.True(DnsClient.ShouldRandomizeName(true, Request(sign: false)));
            Assert.False(DnsClient.ShouldRandomizeName(true, Request(sign: true)));
            Assert.False(DnsClient.ShouldRandomizeName(false, Request(sign: false)));
            Assert.False(DnsClient.ShouldRandomizeName(false, Request(sign: true)));
        }

        [Fact]
        public void NormalizeAfterTcFallbackWouldAlterASignedNameSoItIsSkipped()
        {
            DnsDatagram signed = Request(sign: true);
            DnsQuestionRecord question = new DnsQuestionRecord("MixedCase.Example.com", DnsResourceRecordType.A, DnsClass.IN);

            //the guard used on the TC / validation-failure TCP fallback paths
            if (DnsClient.ShouldRandomizeName(true, signed))
                question.NormalizeName();

            Assert.Equal("MixedCase.Example.com", question.Name);
        }
    }
}
