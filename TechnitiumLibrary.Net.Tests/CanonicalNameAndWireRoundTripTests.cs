using System;
using System.IO;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class CanonicalNameAndWireRoundTripTests
    {
        // valid compressed Ed25519 point (the curve base point)
        static readonly byte[] Ed25519BasePoint = Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666");

        [Fact]
        public void PtrCanonicalNameIsLowercase()
        {
            AssertCanonicalLowercase(new DnsPTRRecordData("Ptr.Example.COM"), "ptr.example.com");
        }

        [Fact]
        public void NsCanonicalNameIsLowercase()
        {
            AssertCanonicalLowercase(new DnsNSRecordData("Ns.Example.COM"), "ns.example.com");
        }

        [Fact]
        public void CnameCanonicalNameIsLowercase()
        {
            AssertCanonicalLowercase(new DnsCNAMERecordData("Alias.Example.COM"), "alias.example.com");
        }

        [Fact]
        public void AaaaDnameAndDnskeyRoundTripOnTheWire()
        {
            DnsAAAARecordData aaaa = new DnsAAAARecordData(IPAddress.Parse("2001:db8::53"));
            DnsDNAMERecordData dname = new DnsDNAMERecordData("Target.Example.NET");
            DnsDNSKEYRecordData dnsKey = new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint, 3, DnssecAlgorithm.ED25519,
                new DnssecEddsaPublicKey(Ed25519BasePoint, DnssecAlgorithm.ED25519));

            DnsDatagram message = new DnsDatagram(11, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.AAAA, DnsClass.IN)],
                [
                    new DnsResourceRecord("example.com", DnsResourceRecordType.AAAA, DnsClass.IN, 60, aaaa),
                    new DnsResourceRecord("example.com", DnsResourceRecordType.DNAME, DnsClass.IN, 60, dname),
                    new DnsResourceRecord("example.com", DnsResourceRecordType.DNSKEY, DnsClass.IN, 60, dnsKey)
                ]);

            DnsDatagram read = DnsWire.RoundTrip(message);

            Assert.Equal(IPAddress.Parse("2001:db8::53"), ((DnsAAAARecordData)read.Answer[0].RDATA).Address);
            Assert.Equal("Target.Example.NET", ((DnsDNAMERecordData)read.Answer[1].RDATA).Domain);
            DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)read.Answer[2].RDATA;
            Assert.Equal(DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint, key.Flags);
            Assert.Equal((byte)3, key.Protocol);
            Assert.Equal(DnssecAlgorithm.ED25519, key.Algorithm);
            Assert.Equal(dnsKey.ComputedKeyTag, key.ComputedKeyTag);
        }

        [Fact]
        public void AnameAndAliasRoundTripOnTheWire()
        {
            DnsANAMERecordData aname = new DnsANAMERecordData("Target.Example.NET");
            DnsALIASRecordData alias = new DnsALIASRecordData(DnsResourceRecordType.AAAA, "Target.Example.NET");

            DnsDatagram message = new DnsDatagram(12, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("aname.example.com", DnsResourceRecordType.ANAME, DnsClass.IN)],
                [
                    new DnsResourceRecord("aname.example.com", DnsResourceRecordType.ANAME, DnsClass.IN, 60, aname),
                    new DnsResourceRecord("alias.example.com", DnsResourceRecordType.ALIAS, DnsClass.IN, 60, alias)
                ]);

            DnsDatagram read = DnsWire.RoundTrip(message);

            Assert.Equal("Target.Example.NET", ((DnsANAMERecordData)read.Answer[0].RDATA).Domain);
            DnsALIASRecordData readAlias = (DnsALIASRecordData)read.Answer[1].RDATA;
            Assert.Equal(DnsResourceRecordType.AAAA, readAlias.Type);
            Assert.Equal("Target.Example.NET", readAlias.Domain);
        }

        static void AssertCanonicalLowercase(DnsResourceRecordData data, string expectedDomain)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                data.WriteCanonicalRecordData(stream);
                byte[] wire = stream.ToArray();
                byte[] expected = EncodeDomain(expectedDomain);

                Assert.Equal(expected, wire);
                for (int i = 0; i < wire.Length; i++)
                    Assert.False((wire[i] >= (byte)'A') && (wire[i] <= (byte)'Z'));
            }
        }

        static byte[] EncodeDomain(string domain)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DnsDatagram.SerializeDomainName(domain, stream);
                return stream.ToArray();
            }
        }
    }
}
