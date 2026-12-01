using System.Collections.Generic;
using System.IO;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class SvcbCanonicalTargetNameTests
    {
        [Fact]
        public void CanonicalSerializeLowercasesTargetNameAndLeavesTheWireCacheMixedCase()
        {
            DnsSVCBRecordData mixed = new DnsSVCBRecordData(1, "Svc.Example.COM", Parameters());
            byte[] wire = Write(mixed);

            byte[] canonical = Canonical(mixed);
            byte[] expected = Canonical(new DnsSVCBRecordData(1, "svc.example.com", Parameters()));

            Assert.Equal(expected, canonical);
            Assert.Equal(wire, Write(mixed));
            Assert.NotEqual(RData(wire), canonical);
        }

        [Fact]
        public void ParsedMixedCaseWireCanonicalizesAndMatchesTheDnssecHash()
        {
            foreach (DnsResourceRecordType type in new[] { DnsResourceRecordType.SVCB, DnsResourceRecordType.HTTPS })
            {
                DnsSVCBRecordData mixed = new DnsSVCBRecordData(1, "Svc.Example.COM", Parameters());
                DnsSVCBRecordData parsed = Parse(Write(mixed));
                DnsSVCBRecordData lower = new DnsSVCBRecordData(parsed.SvcPriority, DnsDatagram.ToLowerInvariantAscii(parsed.TargetName), parsed.SvcParams);

                Assert.Equal("Svc.Example.COM", parsed.TargetName);
                Assert.Equal(Canonical(lower), Canonical(parsed));
                Assert.Equal(Hash(type, lower), Hash(type, parsed));
            }
        }

        static Dictionary<DnsSvcParamKey, DnsSvcParamValue> Parameters()
        {
            return new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                { DnsSvcParamKey.Port, new DnsSvcPortParamValue(443) }
            };
        }

        static byte[] Write(DnsSVCBRecordData data)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                data.WriteTo(stream);
                return stream.ToArray();
            }
        }

        static byte[] Canonical(DnsSVCBRecordData data)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                data.WriteCanonicalRecordData(stream);
                return stream.ToArray();
            }
        }

        static byte[] RData(byte[] wireWithLength)
        {
            byte[] rdata = new byte[wireWithLength.Length - 2];
            System.Array.Copy(wireWithLength, 2, rdata, 0, rdata.Length);
            return rdata;
        }

        static DnsSVCBRecordData Parse(byte[] wireWithLength)
        {
            using (MemoryStream stream = new MemoryStream(wireWithLength, writable: false))
                return new DnsSVCBRecordData(stream);
        }

        static byte[] Hash(DnsResourceRecordType type, DnsSVCBRecordData data)
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", type, DnsClass.IN, 300, data);
            DnsRRSIGRecordData rrsig = new DnsRRSIGRecordData(type, DnssecAlgorithm.RSASHA256, 2, 300, 2000000000u, 1700000000u, 12345, "example.com", new byte[] { 0x01 });

            Assert.True(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, new DnsResourceRecord[] { record }, out byte[] hash, out _));
            return hash;
        }
    }
}
