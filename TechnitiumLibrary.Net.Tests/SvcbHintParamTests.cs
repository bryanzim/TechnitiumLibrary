using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    // RFC 9460 SVCB/HTTPS parameter wire + validation for ipv4hint / ipv6hint / ech / dohpath.
    public sealed class SvcbHintParamTests
    {
        [Fact]
        public void Ipv4HintRoundTripsOnTheWireAndInPresentation()
        {
            DnsSvcIPv4HintParamValue hints = new DnsSvcIPv4HintParamValue([IPAddress.Parse("192.0.2.1"), IPAddress.Parse("198.51.100.2")]);
            DnsSVCBRecordData svcb = Record(hints: hints);

            DnsSVCBRecordData parsed = RoundTrip(svcb);
            DnsSvcIPv4HintParamValue read = Assert.IsType<DnsSvcIPv4HintParamValue>(parsed.SvcParams[DnsSvcParamKey.IPv4Hint]);

            Assert.Equal(2, read.Addresses.Count);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), read.Addresses[0]);
            Assert.Equal(IPAddress.Parse("198.51.100.2"), read.Addresses[1]);
            Assert.Equal("192.0.2.1,198.51.100.2", read.ToString());
            Assert.True(hints.Equals(DnsSvcIPv4HintParamValue.Parse(read.ToString())));
        }

        [Fact]
        public void Ipv6HintRoundTripsOnTheWireAndInPresentation()
        {
            DnsSvcIPv6HintParamValue hints = new DnsSvcIPv6HintParamValue([IPAddress.Parse("2001:db8::1"), IPAddress.Parse("2001:db8::2")]);
            DnsSVCBRecordData svcb = Record(ipv6: hints);

            DnsSVCBRecordData parsed = RoundTrip(svcb);
            DnsSvcIPv6HintParamValue read = Assert.IsType<DnsSvcIPv6HintParamValue>(parsed.SvcParams[DnsSvcParamKey.IPv6Hint]);

            Assert.Equal(2, read.Addresses.Count);
            Assert.Equal(IPAddress.Parse("2001:db8::1"), read.Addresses[0]);
            Assert.Equal(IPAddress.Parse("2001:db8::2"), read.Addresses[1]);
            Assert.True(hints.Equals(DnsSvcIPv6HintParamValue.Parse(read.ToString())));
        }

        [Fact]
        public void EchRoundTripsOpaqueBase64()
        {
            byte[] config = new byte[] { 0x00, 0x01, 0x02, 0xFE };
            DnsSvcEchParamValue ech = new DnsSvcEchParamValue(Convert.ToBase64String(config));
            DnsSVCBRecordData parsed = RoundTrip(Record(ech: ech));

            DnsSvcEchParamValue read = Assert.IsType<DnsSvcEchParamValue>(parsed.SvcParams[DnsSvcParamKey.ECH]);
            Assert.Equal(config, read.Value);
            Assert.Equal(Convert.ToBase64String(config), read.ToString());
        }

        [Fact]
        public void DohPathRoundTripsAValidTemplate()
        {
            DnsSvcDoHPathParamValue path = new DnsSvcDoHPathParamValue("/dns-query{?dns}");
            DnsSVCBRecordData parsed = RoundTrip(Record(dohPath: path));

            DnsSvcDoHPathParamValue read = Assert.IsType<DnsSvcDoHPathParamValue>(parsed.SvcParams[DnsSvcParamKey.DoHPath]);
            Assert.Equal("/dns-query{?dns}", read.ToString());
        }

        [Fact]
        public void Ipv4HintRejectsEmptyOrOddLengthWireValues()
        {
            Assert.Throws<ArgumentException>(() => new DnsSvcIPv4HintParamValue(Array.Empty<IPAddress>()));
            Assert.Throws<ArgumentException>(() => new DnsSvcIPv4HintParamValue([IPAddress.IPv6Loopback]));

            using (MemoryStream stream = new MemoryStream(new byte[] { 0x00, 0x01, 0x00 }))
                Assert.Throws<DnsClientException>(() => new DnsSvcIPv4HintParamValue(stream));
        }

        [Fact]
        public void Ipv6HintRejectsOddLengthWireValues()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 }))
                Assert.Throws<DnsClientException>(() => new DnsSvcIPv6HintParamValue(stream));
        }

        [Fact]
        public void DohPathRejectsTemplatesWithoutADnsVariable()
        {
            Assert.Throws<ArgumentException>(() => new DnsSvcDoHPathParamValue("/dns-query"));
            Assert.Throws<ArgumentException>(() => new DnsSvcDoHPathParamValue("dns-query{?dns}"));
        }

        [Fact]
        public void CombinedHintsEchAndDohPathRoundTripTogether()
        {
            Dictionary<DnsSvcParamKey, DnsSvcParamValue> parameters = new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                { DnsSvcParamKey.IPv4Hint, new DnsSvcIPv4HintParamValue([IPAddress.Parse("192.0.2.9")]) },
                { DnsSvcParamKey.ECH, new DnsSvcEchParamValue(Convert.ToBase64String(new byte[] { 0xAA })) },
                { DnsSvcParamKey.IPv6Hint, new DnsSvcIPv6HintParamValue([IPAddress.Parse("2001:db8::9")]) },
                { DnsSvcParamKey.DoHPath, new DnsSvcDoHPathParamValue("/dns-query{?dns}") }
            };

            DnsSVCBRecordData parsed = RoundTrip(new DnsSVCBRecordData(1, "svc.example.net", parameters));

            Assert.Equal(4, parsed.SvcParams.Count);
            Assert.IsType<DnsSvcIPv4HintParamValue>(parsed.SvcParams[DnsSvcParamKey.IPv4Hint]);
            Assert.IsType<DnsSvcEchParamValue>(parsed.SvcParams[DnsSvcParamKey.ECH]);
            Assert.IsType<DnsSvcIPv6HintParamValue>(parsed.SvcParams[DnsSvcParamKey.IPv6Hint]);
            Assert.IsType<DnsSvcDoHPathParamValue>(parsed.SvcParams[DnsSvcParamKey.DoHPath]);
        }

        static DnsSVCBRecordData Record(DnsSvcIPv4HintParamValue hints = null, DnsSvcIPv6HintParamValue ipv6 = null, DnsSvcEchParamValue ech = null, DnsSvcDoHPathParamValue dohPath = null)
        {
            Dictionary<DnsSvcParamKey, DnsSvcParamValue> parameters = new Dictionary<DnsSvcParamKey, DnsSvcParamValue>();
            if (hints is not null)
                parameters[DnsSvcParamKey.IPv4Hint] = hints;
            if (ech is not null)
                parameters[DnsSvcParamKey.ECH] = ech;
            if (ipv6 is not null)
                parameters[DnsSvcParamKey.IPv6Hint] = ipv6;
            if (dohPath is not null)
                parameters[DnsSvcParamKey.DoHPath] = dohPath;

            return new DnsSVCBRecordData(1, "svc.example.net", parameters);
        }

        static DnsSVCBRecordData RoundTrip(DnsSVCBRecordData svcb)
        {
            DnsDatagram message = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.SVCB, DnsClass.IN)],
                [new DnsResourceRecord("example.com", DnsResourceRecordType.SVCB, DnsClass.IN, 300, svcb)]);

            return (DnsSVCBRecordData)DnsWire.RoundTrip(message).Answer[0].RDATA;
        }
    }
}
