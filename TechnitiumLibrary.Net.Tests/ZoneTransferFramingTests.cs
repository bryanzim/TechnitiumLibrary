using System.Collections.Generic;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZoneTransferFramingTests
    {
        [Fact]
        public void IxfrMessageEndingOnOldSoaIsNotFinal()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsDatagram first = Message(request, [
                Soa(42),
                Soa(40)
            ]);

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
        }

        [Fact]
        public void IxfrMessageEndingOnMiddleNewSoaIsNotFinal()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsDatagram first = Message(request, [
                Soa(42),
                Soa(40),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                Soa(42)
            ]);

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
        }

        [Fact]
        public void CompleteIxfrMessageIsFinal()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsDatagram first = Message(request, [
                Soa(42),
                Soa(40),
                new DnsResourceRecord("old.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.2"))),
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                Soa(42)
            ]);

            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
        }

        [Fact]
        public void AxfrStyleClosingSoaOnlyMessageIsFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, [
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))
            ]);
            DnsDatagram last = Message(request, [Soa(42)]);
            first.NextDatagram = last;

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, last, false));
        }

        [Fact]
        public void IxfrNotModifiedSingleSoaIsFinal()
        {
            DnsDatagram request = IxfrRequest(42);
            DnsDatagram first = Message(request, [Soa(42)]);

            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
        }

        [Fact]
        public void AxfrEndsOnlyWhenTheClosingSoaSerialMatches()
        {
            DnsDatagram request = AxfrRequest();
            DnsResourceRecord address = new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsDatagram matched = Message(request, [Soa(42), address, Soa(42)]);
            DnsDatagram mismatched = Message(request, [Soa(42), address, Soa(99)]);

            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, matched, matched, true));
            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, mismatched, mismatched, true));
        }

        [Fact]
        public void AxfrSecondMessageWithADifferentSerialIsNotFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, [
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))
            ]);
            DnsDatagram last = Message(request, [Soa(7)]);
            first.NextDatagram = last;

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, last, false));
        }

        [Fact]
        public void EmptyAnswerDoesNotEndAZoneTransfer()
        {
            DnsDatagram axfr = AxfrRequest();
            DnsDatagram ixfr = IxfrRequest(40);
            DnsDatagram emptyAxfr = Message(axfr, []);
            DnsDatagram emptyIxfr = Message(ixfr, []);

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(axfr, emptyAxfr, emptyAxfr, true));
            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(ixfr, emptyIxfr, emptyIxfr, true));
        }

        [Fact]
        public void ManyEmptyZoneTransferMessagesDoNotOverflow()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, []);
            DnsDatagram tail = AppendEmptyMessages(request, first, 4000);

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, tail, false));
        }

        [Fact]
        public void ManyEmptyMessagesAfterACompleteAxfrStayFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, [
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                Soa(42)
            ]);
            DnsDatagram tail = AppendEmptyMessages(request, first, 4000);

            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, tail, false));
        }

        [Fact]
        public void CyclicZoneTransferChainDoesNotHang()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, []);
            DnsDatagram unreachable = Message(request, []);
            first.NextDatagram = first;

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, unreachable, false));
        }

        [Fact]
        public void EmptyMessageAfterACompleteAxfrStaysFinal()
        {
            DnsDatagram request = AxfrRequest();
            DnsDatagram first = Message(request, [
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                Soa(42)
            ]);
            DnsDatagram empty = Message(request, []);
            first.NextDatagram = empty;

            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, empty, false));
        }

        [Fact]
        public void IntermediateIxfrSoaMessageIsNotFinal()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsDatagram first = Message(request, [
                Soa(42),
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1")))
            ]);
            DnsDatagram oldSoaOnly = Message(request, [Soa(40)]);
            first.NextDatagram = oldSoaOnly;

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));
            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, oldSoaOnly, false));
        }

        [Fact]
        public void IxfrClosingSoaInALaterMessageIsFinal()
        {
            DnsDatagram request = IxfrRequest(40);
            DnsDatagram first = Message(request, [
                Soa(42),
                Soa(40),
                new DnsResourceRecord("old.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.2"))),
                Soa(42)
            ]);
            DnsDatagram last = Message(request, [
                new DnsResourceRecord("www.example.com", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                Soa(42)
            ]);

            Assert.False(DnsDatagram.IsFinalZoneTransferMessage(request, first, first, true));

            first.NextDatagram = last;
            Assert.True(DnsDatagram.IsFinalZoneTransferMessage(request, first, last, false));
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

        static DnsDatagram AppendEmptyMessages(DnsDatagram request, DnsDatagram first, int count)
        {
            DnsDatagram tail = first;

            for (int i = 0; i < count; i++)
            {
                DnsDatagram empty = Message(request, []);
                tail.NextDatagram = empty;
                tail = empty;
            }

            return tail;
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
