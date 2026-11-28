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
