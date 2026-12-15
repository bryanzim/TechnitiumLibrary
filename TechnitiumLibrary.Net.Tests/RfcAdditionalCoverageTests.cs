using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RfcAdditionalCoverageTests
    {
        [Fact]
        public void CanonicalLowercaseLeavesLatin1OctetsUnchanged()
        {
            // RFC 4034 section 6.2: only ASCII A-Z are lowercased.
            string owner = "\u00C0.Example.COM";

            Assert.Equal("\u00C0.example.com", DnsDatagram.ToLowerInvariantAscii(owner));
            Assert.NotEqual(DnsDatagram.ToLowerInvariantAscii(owner), owner.ToLowerInvariant());
        }

        [Fact]
        public void NsecNextDomainKeepsItsCaseOnTheWire()
        {
            // RFC 6840: NSEC RDATA owner names are not converted to lowercase.
            DnsNSECRecordData nsec = new DnsNSECRecordData("Example.COM", [DnsResourceRecordType.A, DnsResourceRecordType.NSEC]);

            using (MemoryStream stream = new MemoryStream())
            {
                nsec.WriteCanonicalRecordData(stream);
                byte[] wire = stream.ToArray();

                Assert.True(ContainsSequence(wire, Encoding.ASCII.GetBytes("Example")));
                Assert.False(ContainsSequence(wire, Encoding.ASCII.GetBytes("example")));
                Assert.Contains(DnsResourceRecordType.NSEC, nsec.Types);
            }
        }

        [Fact]
        public void UnknownResourceRecordRoundTripsOpaqueRdata()
        {
            // RFC 3597: unknown RR types are carried as opaque RDATA.
            byte[] rdata = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF };
            DnsDatagram message = DnsWire.Read(MessageWithRData((DnsResourceRecordType)99, rdata));

            Assert.Null(message.ParsingException);
            Assert.IsType<DnsUnknownRecordData>(message.Answer[0].RDATA);

            DnsDatagram roundTrip = DnsWire.RoundTrip(message);
            Assert.True(ContainsSequence(DnsWire.Write(roundTrip), rdata));
            Assert.Equal("\\# 4 DEADBEEF", roundTrip.Answer[0].RDATA.ToZoneFileEntry());
        }

        [Fact]
        public void NullMxUsesTheRootExchange()
        {
            // RFC 7505: a null MX has preference 0 and exchange "." (root).
            DnsMXRecordData mx = new DnsMXRecordData(0, "");
            DnsDatagram read = DnsWire.RoundTrip(Record("example.com", DnsResourceRecordType.MX, mx));

            Assert.Equal((ushort)0, ((DnsMXRecordData)read.Answer[0].RDATA).Preference);
            Assert.Equal("", ((DnsMXRecordData)read.Answer[0].RDATA).Exchange);

            byte[] wire = DnsWire.Write(read);
            Assert.Contains((byte)0, wire); // root label terminator for the exchange
        }

        [Fact]
        public void SvcbNoDefaultAlpnRequiresAnAlpnParameter()
        {
            // RFC 9460: no-default-alpn must appear together with alpn.
            Dictionary<DnsSvcParamKey, DnsSvcParamValue> svcParams = new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                { DnsSvcParamKey.No_Default_ALPN, new DnsSvcAlpnParamValue() }
            };

            DnsSVCBRecordData svcb = new DnsSVCBRecordData(1, "svc.example.com", svcParams);
            DnsClientException ex = Assert.Throws<DnsClientException>(() => svcb.WriteCanonicalRecordData(new MemoryStream()));
            Assert.Contains("no-default-alpn", ex.Message);
        }

        [Fact]
        public void HttpsAliasModeRoundTripsWithPriorityZero()
        {
            DnsSVCBRecordData https = new DnsSVCBRecordData(0, "alias.example.net", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>());
            DnsDatagram message = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.HTTPS, DnsClass.IN)],
                [new DnsResourceRecord("example.com", DnsResourceRecordType.HTTPS, DnsClass.IN, 60, https)]);

            DnsDatagram read = DnsWire.RoundTrip(message);
            DnsSVCBRecordData parsed = (DnsSVCBRecordData)read.Answer[0].RDATA;

            Assert.Equal(DnsResourceRecordType.HTTPS, read.Answer[0].Type);
            Assert.Equal((ushort)0, parsed.SvcPriority);
            Assert.Equal("alias.example.net", parsed.TargetName);
            Assert.Empty(parsed.SvcParams);
        }

        [Fact]
        public void EdnsExpireQueryFormHasAnEmptyValue()
        {
            // RFC 7314: queries send EXPIRE with length 0.
            EDnsExpireOptionData expire = new EDnsExpireOptionData();
            Assert.Null(expire.Expire);
            Assert.Equal(0, expire.UncompressedLength);

            DnsDatagram message = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN)],
                udpPayloadSize: 1232,
                options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, expire)]);

            EDnsExpireOptionData read = (EDnsExpireOptionData)DnsWire.RoundTrip(message).EDNS.Options[0].Data;
            Assert.Null(read.Expire);
        }

        [Fact]
        public void DomainNameRejectsAnOversizedLabelOrName()
        {
            Assert.False(DnsClient.IsDomainNameValid(new string('a', 64) + ".example.com"));
            Assert.Throws<DnsClientException>(() => DnsClient.IsDomainNameValid(new string('a', 64) + ".example.com", true));

            string tooLong = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 63);
            Assert.True(tooLong.Length > 253);
            Assert.False(DnsClient.IsDomainNameValid(tooLong));
        }

        [Fact]
        public void CompressionPointerDepthIsBounded()
        {
            // Eleven nested compression pointers that point backward exceed the default depth of 10.
            using (MemoryStream stream = new MemoryStream())
            {
                stream.Write(new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 0 });

                int[] pointerOffsets = new int[11];
                for (int i = 0; i < pointerOffsets.Length; i++)
                {
                    pointerOffsets[i] = (int)stream.Position;
                    int target = (i == 0) ? 0 : pointerOffsets[i - 1];
                    stream.WriteByte((byte)(0xC0 | (target >> 8)));
                    stream.WriteByte((byte)(target & 0xFF));
                }

                stream.Position = pointerOffsets[pointerOffsets.Length - 1];

                DnsClientException ex = Assert.Throws<DnsClientException>(() => DnsDatagram.DeserializeDomainName(stream));
                Assert.Contains("max depth", ex.Message);
            }
        }

        [Theory]
        [InlineData(0x40)]
        [InlineData(0x80)]
        public void ReservedWireLabelTypesAreRejected(byte labelType)
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { labelType, 0x00 }))
            {
                DnsClientException ex = Assert.Throws<DnsClientException>(() => DnsDatagram.DeserializeDomainName(stream));
                Assert.Contains("label length", ex.Message);
            }
        }

        [Fact]
        public void InAddrArpaReverseDomainMapsToTheIpv4Address()
        {
            Assert.Equal(IPAddress.Parse("192.0.2.1"), IPAddressExtensions.ParseReverseDomain("1.2.0.192.in-addr.arpa"));
            Assert.Equal("1.2.0.192.in-addr.arpa", IPAddress.Parse("192.0.2.1").GetReverseDomain());
        }

        [Fact]
        public void Ip6ArpaReverseDomainMapsToTheIpv6Address()
        {
            const string loopbackPtr = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";
            const string docPtr = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";

            Assert.Equal(loopbackPtr, IPAddress.Parse("::1").GetReverseDomain());
            Assert.Equal(docPtr, IPAddress.Parse("2001:db8::1").GetReverseDomain());
            Assert.Equal(IPAddress.Parse("::1"), IPAddressExtensions.ParseReverseDomain(loopbackPtr));
            Assert.Equal(IPAddress.Parse("2001:db8::1"), IPAddressExtensions.ParseReverseDomain(docPtr));
        }

        [Fact]
        public void DnsQuestionRecordFromIpAddressBuildsAPtrQuestion()
        {
            DnsQuestionRecord ipv4 = new DnsQuestionRecord(IPAddress.Parse("192.0.2.1"), DnsClass.IN);
            Assert.Equal("1.2.0.192.in-addr.arpa", ipv4.Name);
            Assert.Equal(DnsResourceRecordType.PTR, ipv4.Type);
            Assert.Equal(DnsClass.IN, ipv4.Class);

            DnsQuestionRecord ipv6 = new DnsQuestionRecord(IPAddress.Parse("2001:db8::1"), DnsClass.IN);
            Assert.Equal("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", ipv6.Name);
            Assert.Equal(DnsResourceRecordType.PTR, ipv6.Type);
            Assert.Equal(DnsClass.IN, ipv6.Class);
        }

        [Fact]
        public void InAddrArpaRejectsNonCanonicalLabels()
        {
            Assert.False(IPAddressExtensions.TryParseReverseDomain("01.2.0.192.in-addr.arpa", out _));
            Assert.False(IPAddressExtensions.TryParseReverseDomain("001.2.0.192.in-addr.arpa", out _));
            Assert.False(IPAddressExtensions.TryParseReverseDomain("+1.2.0.192.in-addr.arpa", out _));
            Assert.True(IPAddressExtensions.TryParseReverseDomain("0.2.0.192.in-addr.arpa", out IPAddress address));
            Assert.Equal(IPAddress.Parse("192.0.2.0"), address);
        }

        [Fact]
        public void NsecBitmapEmitsAWindowWhoseOnlyBitIsZero()
        {
            // Type 256 (URI) is window 1, bit 0 — the bitmap length must still be written.
            DnsNSECRecordData nsec = new DnsNSECRecordData("example.com", [DnsResourceRecordType.URI]);

            using (MemoryStream stream = new MemoryStream())
            {
                nsec.WriteCanonicalRecordData(stream);
                byte[] wire = stream.ToArray();

                Assert.True(ContainsSequence(wire, new byte[] { 0x01, 0x01, 0x80 }));
            }

            DnsNSECRecordData read = (DnsNSECRecordData)DnsWire.RoundTrip(Record("example.com", DnsResourceRecordType.NSEC, nsec)).Answer[0].RDATA;
            Assert.Equal(new DnsResourceRecordType[] { DnsResourceRecordType.URI }, read.Types);
        }

        static DnsDatagram Record(string name, DnsResourceRecordType type, DnsResourceRecordData data)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(name, type, DnsClass.IN)],
                [new DnsResourceRecord(name, type, DnsClass.IN, 3600, data)]);
        }

        static bool ContainsSequence(byte[] haystack, byte[] needle)
        {
            for (int i = 0; i <= haystack.Length - needle.Length; i++)
            {
                if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
                    return true;
            }

            return false;
        }

        static byte[] MessageWithRData(DnsResourceRecordType type, byte[] rdata)
        {
            byte[] name = new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] wire = new byte[12 + name.Length + 4 + 2 + name.Length + 10 + rdata.Length];
            wire[5] = 1;
            wire[7] = 1;
            name.CopyTo(wire, 12);
            int questionType = 12 + name.Length;
            wire[questionType + 1] = 1;
            wire[questionType + 3] = 1;
            int answer = questionType + 4;
            wire[answer] = 0xC0;
            wire[answer + 1] = 0x0C;
            wire[answer + 2] = (byte)((ushort)type >> 8);
            wire[answer + 3] = (byte)type;
            wire[answer + 5] = 1;
            wire[answer + 10] = (byte)(rdata.Length >> 8);
            wire[answer + 11] = (byte)rdata.Length;
            rdata.CopyTo(wire, answer + 12);
            return wire;
        }
    }
}
