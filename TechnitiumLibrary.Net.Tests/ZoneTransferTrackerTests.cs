using System;
using System.Collections.Generic;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZoneTransferTrackerTests
    {
        [Fact]
        public void AxfrCompletesIncrementallyAcrossMessages()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));
            Assert.False(tracker.Add(Message(request, [])));
            Assert.False(tracker.Add(Message(request, [Address("b")])));
            Assert.True(tracker.Add(Message(request, [Soa(42)])));
        }

        [Fact]
        public void EmptyTrailingMessageAfterCompleteAxfrStaysFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.True(tracker.Add(Message(request, [Soa(42), Address("a"), Soa(42)])));
            Assert.True(tracker.Add(Message(request, [])));
        }

        [Fact]
        public void IxfrNotModifiedIsFinal()
        {
            DnsDatagram request = IxfrRequest(42);
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.True(tracker.Add(Message(request, [Soa(42)])));
        }

        [Fact]
        public void IxfrIncrementalNeedsThirdOpeningSoa()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.False(tracker.Add(Message(request, [Soa(42), Soa(40), Address("old"), Soa(42)])));
            Assert.False(tracker.Add(Message(request, [Address("new")])));
            Assert.True(tracker.Add(Message(request, [Soa(42)])));
        }

        [Fact]
        public void MismatchedClosingSerialIsNotFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));
            Assert.False(tracker.Add(Message(request, [Soa(7)])));
        }

        [Fact]
        public void ErrorRcodeIsTerminalEvenWithEmptyAnswer()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);
            DnsDatagram refused = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.Refused, request.Question);

            Assert.True(tracker.Add(refused));
        }

        [Fact]
        public void TrackerMatchesStatelessHelperOnRandomizedChains()
        {
            Random random = new Random(1234);

            for (int iteration = 0; iteration < 300; iteration++)
            {
                bool ixfr = random.Next(2) == 0;
                DnsDatagram request = ixfr ? IxfrRequest(40) : AxfrRequest();
                DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

                DnsDatagram first = null;
                DnsDatagram last = null;

                for (int i = 0; i < 6; i++)
                {
                    List<DnsResourceRecord> records = new List<DnsResourceRecord>();
                    int count = random.Next(0, 4);
                    for (int j = 0; j < count; j++)
                    {
                        int pick = random.Next(4);
                        records.Add(pick switch
                        {
                            0 => Soa(42),
                            1 => Soa(40),
                            _ => Address("h" + j)
                        });
                    }

                    DnsDatagram message = Message(request, records);
                    bool isFirst = first is null;
                    if (isFirst)
                        first = message;
                    else
                        last.NextDatagram = message;

                    last = message;

                    //RFC 5936: tracker fails fast when the first message lacks an opening SOA
                    if (isFirst && ((records.Count == 0) || (records[0].RDATA is not DnsSOARecordData)))
                    {
                        Assert.Throws<DnsClientException>(() => tracker.Add(message));
                        break;
                    }

                    bool expected = DnsDatagram.IsFinalZoneTransferMessage(request, first, last, isFirst);
                    bool actual = tracker.Add(message);

                    Assert.Equal(expected, actual);
                }
            }
        }

        [Fact]
        public void MessageCountCapIsEnforced()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request, new DnsZoneTransferLimits { MaxMessages = 3 });

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));
            Assert.False(tracker.Add(Message(request, [Address("b")])));
            Assert.False(tracker.Add(Message(request, [Address("c")])));
            Assert.Throws<DnsClientException>(() => tracker.Add(Message(request, [Address("d")])));
        }

        [Fact]
        public void ByteCapIsEnforced()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram big = Message(request, [Soa(42), Address("a"), Address("b")]);
            long size = big.GetUncompressedSize();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request, new DnsZoneTransferLimits { MaxBytes = size + (size / 2) });

            Assert.False(tracker.Add(big));
            Assert.Throws<DnsClientException>(() => tracker.Add(Message(request, [Address("c"), Address("d"), Address("e")])));
        }

        [Fact]
        public void EmptyMessageCapIsEnforced()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request, new DnsZoneTransferLimits { MaxEmptyMessages = 5 });

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));

            for (int i = 0; i < 5; i++)
                Assert.False(tracker.Add(Message(request, [])));

            Assert.Throws<DnsClientException>(() => tracker.Add(Message(request, [])));
        }

        [Fact]
        public void DurationCapIsEnforced()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request, new DnsZoneTransferLimits { MaxDuration = TimeSpan.Zero });

            System.Threading.Thread.Sleep(5);

            Assert.Throws<DnsClientZoneTransferAbandonedException>(() => tracker.Add(Message(request, [Soa(42)])));
        }

        [Fact]
        public void FirstMessageWithoutSoaFailsFast()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.Throws<DnsClientException>(() => tracker.Add(Message(request, [Address("a")])));
            Assert.Throws<DnsClientException>(() => tracker.Add(Message(request, [])));
        }

        [Fact]
        public void HugeEmptyStreamIsRejectedLongBeforeOverflowing()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);
            DnsDatagram empty = Message(request, []);

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));

            int accepted = 0;
            Assert.Throws<DnsClientException>(() =>
            {
                for (int i = 0; i < 1_000_000; i++)
                {
                    tracker.Add(empty);
                    accepted++;
                }
            });

            Assert.Equal(DnsZoneTransferLimits.DefaultMaxEmptyMessages, accepted);
        }

        [Fact]
        public void LargeLegitimateTransferStaysLinear()
        {
            DnsDatagram request = AxfrRequest();
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);

            Assert.False(tracker.Add(Message(request, [Soa(42), Address("a")])));

            DnsDatagram body = Message(request, [Address("b")]);
            for (int i = 0; i < 50_000; i++)
                Assert.False(tracker.Add(body));

            Assert.True(tracker.Add(Message(request, [Soa(42)])));
        }

        static DnsResourceRecord Address(string name)
        {
            return new DnsResourceRecord(name + ".example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
        }

        static DnsDatagram IxfrRequest(uint clientSerial)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.IXFR, DnsClass.IN)],
                null,
                [Soa(clientSerial)]);
        }

        static DnsDatagram AxfrRequest()
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.AXFR, DnsClass.IN)]);
        }

        static DnsDatagram Message(DnsDatagram request, IReadOnlyList<DnsResourceRecord> answers)
        {
            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, answers);
        }

        static DnsResourceRecord Soa(uint serial)
        {
            return new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", serial, 3600, 600, 86400, 60));
        }
    }
}
