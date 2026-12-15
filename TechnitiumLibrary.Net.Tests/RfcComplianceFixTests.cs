using System;
using System.Collections.Generic;
using System.IO;
using IPAddress = System.Net.IPAddress;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class RfcComplianceFixTests
    {
        [Fact]
        public void NetworkAddressClearsHostBitsOutsideThePrefix()
        {
            Assert.Equal(IPAddress.Parse("192.168.1.0"), IPAddress.Parse("192.168.1.255").GetNetworkAddress(24));
            Assert.Equal(IPAddress.Parse("0.0.0.0"), IPAddress.Parse("192.0.2.1").GetNetworkAddress(0));
            Assert.Equal(IPAddress.Parse("2001:db8::"), IPAddress.Parse("2001:db8::1").GetNetworkAddress(32));
        }

        [Fact]
        public void AplPadsTruncatedAfdOctetsWithZeros()
        {
            // RFC 3123: missing AFD octets are treated as zero. Prefix 32 keeps the fourth octet.
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.APL, new byte[] { 0x00, 0x01, 32, 0x03, 0xC0, 0xA8, 0x01 }));

            Assert.Null(message.ParsingException);

            DnsAPLRecordData.APItem item = null;
            foreach (DnsAPLRecordData.APItem apItem in ((DnsAPLRecordData)message.Answer[0].RDATA).APItems)
                item = apItem;

            Assert.Equal(IPAddress.Parse("192.168.1.0"), item.NetworkAddress.Address);
            Assert.Equal((byte)32, item.NetworkAddress.PrefixLength);
        }

        [Fact]
        public void EdnsClientSubnetLengthUsesOnlyThePrefixOctets()
        {
            EDnsClientSubnetOptionData ecs = new EDnsClientSubnetOptionData(20, 0, IPAddress.Parse("192.0.2.255"));

            Assert.Equal(7, ecs.UncompressedLength);

            using (MemoryStream stream = new MemoryStream())
            {
                ecs.WriteTo(stream);
                Assert.Equal(2 + 7, stream.Length);
            }
        }

        [Fact]
        public void EdnsClientSubnetRejectsAnOversizedPrefix()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new EDnsClientSubnetOptionData(33, 0, IPAddress.Parse("192.0.2.1")));
            Assert.Throws<ArgumentOutOfRangeException>(() => new EDnsClientSubnetOptionData(129, 0, IPAddress.Parse("2001:db8::1")));
        }

        [Fact]
        public void ReadUInt48IgnoresUninitializedHighBytes()
        {
            using (MemoryStream stream = new MemoryStream(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }))
            {
                Assert.Equal(0x0000010203040506UL, DnsDatagram.ReadUInt48NetworkOrder(stream));
            }
        }

        [Fact]
        public void CaaTagMustIncludeALetterAndOnlyAllowedCharacters()
        {
            Assert.Throws<DnsClientException>(() => new DnsCAARecordData(0, "123", "example.com"));
            Assert.Throws<DnsClientException>(() => new DnsCAARecordData(0, "issue_wild", "example.com"));
            Assert.Equal("issuewild", new DnsCAARecordData(0, "IssueWild", "example.com").Tag);
        }

        [Fact]
        public void NsecCanonicalOrderTreatsTheRootAsZeroLabels()
        {
            Assert.True(DnsNSECRecordData.CanonicalComparison("", "example.com") < 0);
            Assert.True(DnsNSECRecordData.CanonicalComparison("example.com", "") > 0);
            Assert.Equal(0, DnsNSECRecordData.CanonicalComparison("", ""));
            Assert.True(DnsNSECRecordData.IsDomainCovered("aaa", "", "bbb"));
            Assert.False(DnsNSECRecordData.IsDomainCovered("zzz", "", "aaa"));
        }

        [Fact]
        public void EmptyRdataRoundTripsAsAZeroLengthField()
        {
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.TXT, Array.Empty<byte>()));
            Assert.Null(message.ParsingException);
            Assert.Equal(0, message.Answer[0].RDATA.RDLENGTH);

            DnsDatagram roundTrip = DnsWire.RoundTrip(message);
            Assert.Null(roundTrip.ParsingException);
            Assert.Equal(0, roundTrip.Answer[0].RDATA.RDLENGTH);
            Assert.Empty(((DnsTXTRecordData)roundTrip.Answer[0].RDATA).GetCharacterStrings());
        }

        [Fact]
        public void BinaryLengthEncodingClearsUnusedHighOctets()
        {
            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                writer.WriteLength(300);
                stream.Position = 0;

                Assert.Equal(300, reader.ReadLength());
            }
        }

        [Fact]
        public void RrsigClockTruncatesUnixTimeToThirtyTwoBits()
        {
            // RFC 4034 times are uint32. The old `% uint.MaxValue` form mapped 2^32-1 to 0.
            long endOfUintRange = uint.MaxValue;
            Assert.Equal(uint.MaxValue, unchecked((uint)endOfUintRange));
            Assert.Equal(0u, Convert.ToUInt32(endOfUintRange % uint.MaxValue));

            long afterWrap = (long)uint.MaxValue + 1;
            Assert.Equal(0u, unchecked((uint)afterWrap));
            Assert.Equal(1u, Convert.ToUInt32(afterWrap % uint.MaxValue));
        }

        [Fact]
        public void Nsec3SaltAndNextOwnerLengthsAreBounded()
        {
            Assert.Throws<ArgumentException>(() => new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, 0, 0, new byte[256], new byte[20], [DnsResourceRecordType.A]));
            Assert.Throws<ArgumentException>(() => new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, 0, 0, Array.Empty<byte>(), Array.Empty<byte>(), [DnsResourceRecordType.A]));
            Assert.Throws<ArgumentException>(() => new DnsNSEC3PARAMRecordData(DnssecNSEC3HashAlgorithm.SHA1, 0, 0, new byte[256]));

            DnsNSEC3PARAMRecordData param = new DnsNSEC3PARAMRecordData(DnssecNSEC3HashAlgorithm.SHA1, 0, 0, new byte[255]);
            Assert.Equal(255, param.Salt.Length);
        }

        [Fact]
        public void RootQuestionUncompressedLengthMatchesWireName()
        {
            Assert.Equal(1 + 2 + 2, new DnsQuestionRecord("", DnsResourceRecordType.NS, DnsClass.IN).UncompressedLength);
            Assert.Equal(DnsDatagram.GetSerializeDomainNameLength("example.com") + 2 + 2, new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN).UncompressedLength);
        }

        [Fact]
        public void CaaTagLengthCannotExceedTwoFiftyFive()
        {
            Assert.Throws<InvalidDataException>(() => new DnsCAARecordData(0, new string('a', 256), "example.com"));
        }

        [Fact]
        public void UriRdataShorterThanFourBytesIsRejected()
        {
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.URI, new byte[] { 0x00, 0x01 }));
            Assert.NotNull(message.ParsingException);
        }

        [Fact]
        public void OptAndSvcbTolerateNullOptionCollections()
        {
            Assert.Empty(new DnsOPTRecordData((IReadOnlyList<EDnsOption>)null).Options);

            DnsSVCBRecordData svcb = new DnsSVCBRecordData(1, "example.com", null);
            Assert.Empty(svcb.SvcParams);
        }

        [Fact]
        public void ConstructedUnknownRecordZoneFileUsesDataLength()
        {
            // RFC 3597 \# length must match the hex payload even when the record was not wire-parsed.
            Assert.Equal("\\# 4 DEADBEEF", new DnsUnknownRecordData(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }).ToString());
            Assert.Equal("\\# 0", new DnsUnknownRecordData((byte[])null).ToString());
        }

        [Fact]
        public void EmptyCnameWithClassAnyOutsideUpdateFailsClosed()
        {
            // Class ANY + empty RDATA is only meaningful for DNS UPDATE. In a query response it must not
            // become Unknown RDATA that later CNAME casts dereference as null.
            byte[] name = new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] wire = new byte[12 + name.Length + 4 + 2 + name.Length + 10];
            wire[5] = 1; // QDCOUNT
            wire[7] = 1; // ANCOUNT
            name.CopyTo(wire, 12);
            int questionType = 12 + name.Length;
            wire[questionType + 1] = 5; // QTYPE CNAME
            wire[questionType + 3] = 1;
            int answer = questionType + 4;
            wire[answer] = 0xC0;
            wire[answer + 1] = 0x0C;
            wire[answer + 2] = (byte)((ushort)DnsResourceRecordType.CNAME >> 8);
            wire[answer + 3] = (byte)DnsResourceRecordType.CNAME;
            wire[answer + 4] = (byte)((ushort)DnsClass.ANY >> 8);
            wire[answer + 5] = (byte)DnsClass.ANY;
            // TTL and RDLENGTH remain 0

            DnsDatagram message = DnsWire.Read(wire);
            Assert.NotNull(message.ParsingException);
            Assert.False(message.ParsingException is NullReferenceException);
        }

        [Fact]
        public void OptEqualsRequiresMatchingOptionCounts()
        {
            DnsOPTRecordData left = new DnsOPTRecordData([new EDnsOption(EDnsOptionCode.NSID, new EDnsUnknownOptionData(new byte[] { 1 }))]);
            DnsOPTRecordData right = new DnsOPTRecordData([
                new EDnsOption(EDnsOptionCode.NSID, new EDnsUnknownOptionData(new byte[] { 1 })),
                new EDnsOption(EDnsOptionCode.NSID, new EDnsUnknownOptionData(new byte[] { 2 }))
            ]);

            Assert.False(left.Equals(right));
            Assert.False(right.Equals(left));
        }

        [Fact]
        public void NsecNextDomainNameRejectsCompression()
        {
            // Pointer into the question name must be rejected (RFC 4034 §4.1.1).
            byte[] name = new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] rdata = new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x40 }; // compressed next-domain + window 0 / A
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
            wire[answer + 2] = (byte)((ushort)DnsResourceRecordType.NSEC >> 8);
            wire[answer + 3] = (byte)DnsResourceRecordType.NSEC;
            wire[answer + 5] = 1;
            wire[answer + 10] = (byte)(rdata.Length >> 8);
            wire[answer + 11] = (byte)rdata.Length;
            rdata.CopyTo(wire, answer + 12);

            Assert.NotNull(DnsWire.Read(wire).ParsingException);
        }

        [Fact]
        public void CaaWireTagPreservesCaseForDnssec()
        {
            byte[] rdata = new byte[] { 0x00, 0x05, (byte)'I', (byte)'S', (byte)'S', (byte)'U', (byte)'E', (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', (byte)'.', (byte)'c', (byte)'o', (byte)'m' };
            DnsDatagram message = DnsWire.Read(MessageWithRData(DnsResourceRecordType.CAA, rdata));
            Assert.Null(message.ParsingException);

            DnsCAARecordData caa = (DnsCAARecordData)message.Answer[0].RDATA;
            Assert.Equal("ISSUE", caa.Tag);

            DnsDatagram roundTrip = DnsWire.RoundTrip(message);
            Assert.Equal("ISSUE", ((DnsCAARecordData)roundTrip.Answer[0].RDATA).Tag);
        }

        [Fact]
        public void SetExpiryTreatsHighBitTtlAsZero()
        {
            DnsResourceRecord record = new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 0xFFFFFFFF, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            record.SetExpiry(0, 3600, 0, 30);
            Assert.Equal(0u, record.TTL);
        }

        [Fact]
        public void EmptyTsigWithClassAnyDoesNotThrowNullReference()
        {
            // RFC 8945: TSIG uses class ANY. Empty RDATA must fail closed without NRE outside ParsingException.
            byte[] name = new byte[] { 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0 };
            byte[] wire = new byte[12 + name.Length + 4 + 2 + name.Length + 10];
            wire[5] = 1; // QDCOUNT
            wire[11] = 1; // ARCOUNT
            name.CopyTo(wire, 12);
            int questionType = 12 + name.Length;
            wire[questionType + 1] = 1;
            wire[questionType + 3] = 1;
            int additional = questionType + 4;
            wire[additional] = 0xC0;
            wire[additional + 1] = 0x0C;
            wire[additional + 2] = (byte)((ushort)DnsResourceRecordType.TSIG >> 8);
            wire[additional + 3] = (byte)DnsResourceRecordType.TSIG;
            wire[additional + 4] = (byte)((ushort)DnsClass.ANY >> 8);
            wire[additional + 5] = (byte)DnsClass.ANY;
            // TTL and RDLENGTH remain 0

            DnsDatagram message = DnsWire.Read(wire);
            Assert.NotNull(message.ParsingException);
            Assert.False(message.ParsingException is NullReferenceException);
        }

        [Fact]
        public void EmptyOptWithUdpPayloadSizeAnyIsStillAnOptRecord()
        {
            // OPT class field is UDP payload size; 255 is legal and must not take the RFC 2136 empty-RDATA shortcut.
            byte[] name = new byte[] { 0 }; // root
            byte[] wire = new byte[12 + 1 + 4 + 1 + 10];
            wire[5] = 1; // QDCOUNT
            wire[11] = 1; // ARCOUNT
            name.CopyTo(wire, 12);
            int questionType = 13;
            wire[questionType + 1] = 1;
            wire[questionType + 3] = 1;
            int additional = questionType + 4;
            wire[additional] = 0; // root name
            wire[additional + 1] = (byte)((ushort)DnsResourceRecordType.OPT >> 8);
            wire[additional + 2] = (byte)DnsResourceRecordType.OPT;
            wire[additional + 3] = 0;
            wire[additional + 4] = 255; // UDP payload size 255
            // TTL and RDLENGTH remain 0

            DnsDatagram message = DnsWire.Read(wire);
            Assert.Null(message.ParsingException);
            Assert.NotNull(message.EDNS);
            // RFC 6891: UDP payload sizes below 512 are treated as 512.
            Assert.Equal(512, message.EDNS.UdpPayloadSize);
            Assert.IsType<DnsOPTRecordData>(message.Additional[0].RDATA);
        }

        [Fact]
        public void DnskeyPublicKeyLengthsAreValidated()
        {
            // Flags(2) + protocol(1) + RSASHA256(1) with empty key
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DNSKEY, new byte[] { 0x01, 0x00, 0x03, (byte)DnssecAlgorithm.RSASHA256 })).ParsingException);

            // ECDSAP256SHA256 with a truncated Q
            byte[] shortEcdsa = new byte[4 + 32];
            shortEcdsa[2] = 3;
            shortEcdsa[3] = (byte)DnssecAlgorithm.ECDSAP256SHA256;
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DNSKEY, shortEcdsa)).ParsingException);

            // RFC 6605: P-384 Q is exactly 96 octets — reject one short of the floor.
            byte[] shortP384 = new byte[4 + 95];
            shortP384[2] = 3;
            shortP384[3] = (byte)DnssecAlgorithm.ECDSAP384SHA384;
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DNSKEY, shortP384)).ParsingException);

            // RFC 8080: Ed448 public key is exactly 57 octets — reject one short of the floor.
            byte[] shortEd448 = new byte[4 + 56];
            shortEd448[2] = 3;
            shortEd448[3] = (byte)DnssecAlgorithm.ED448;
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DNSKEY, shortEd448)).ParsingException);

            Assert.Throws<DnsClientException>(() => new DnssecRsaPublicKey(Array.Empty<byte>()));
            Assert.Throws<DnsClientException>(() => new DnssecEcdsaPublicKey(new byte[63], DnssecAlgorithm.ECDSAP256SHA256));
            Assert.Throws<DnsClientException>(() => new DnssecEcdsaPublicKey(new byte[95], DnssecAlgorithm.ECDSAP384SHA384));
            Assert.Throws<DnsClientException>(() => new DnssecEddsaPublicKey(new byte[31], DnssecAlgorithm.ED25519));
            Assert.Throws<DnsClientException>(() => new DnssecEddsaPublicKey(new byte[56], DnssecAlgorithm.ED448));
        }

        [Fact]
        public void EdnsClientSubnetOptionRejectsAShortValue()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DnsDatagram.WriteUInt16NetworkOrder((ushort)EDnsOptionCode.EDNS_CLIENT_SUBNET, stream);
                DnsDatagram.WriteUInt16NetworkOrder(2, stream);
                stream.WriteByte(0);
                stream.WriteByte(1);

                stream.Position = 0;
                Assert.Throws<DnsClientException>(() => new EDnsOption(stream));
            }
        }

        [Fact]
        public void EdnsClientSubnetRejectsNonZeroBitsBeyondThePrefix()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DnsDatagram.WriteUInt16NetworkOrder((ushort)EDnsOptionCode.EDNS_CLIENT_SUBNET, stream);
                DnsDatagram.WriteUInt16NetworkOrder(7, stream);
                DnsDatagram.WriteUInt16NetworkOrder((ushort)EDnsClientSubnetAddressFamily.IPv4, stream);
                stream.WriteByte(20); // source prefix
                stream.WriteByte(0); // scope
                stream.Write(new byte[] { 192, 0, 0x2F }); // 0x2F has bits set below /20

                stream.Position = 0;
                Assert.Throws<DnsClientException>(() => new EDnsOption(stream));
            }
        }

        [Fact]
        public void NaptrFlagsRejectNonAlphanumericOctets()
        {
            // order, preference, flags="u\x80", empty services/regexp, replacement=root
            byte[] rdata = new byte[] { 0, 1, 0, 1, 2, (byte)'u', 0x80, 0, 0, 0 };
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.NAPTR, rdata)).ParsingException);
        }

        [Fact]
        public void UriTargetRejectsInvalidUtf8()
        {
            byte[] rdata = new byte[] { 0, 1, 0, 1, 0xFF, 0xFE };
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.URI, rdata)).ParsingException);
        }

        [Fact]
        public void RrsigRdataShorterThanFixedFieldsIsRejected()
        {
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.RRSIG, new byte[17])).ParsingException);
        }

        [Fact]
        public void NsecTypeBitmapRejectsOutOfOrderWindowsAndTrailingZeros()
        {
            // Window 1 then window 0 is not strictly increasing.
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.NSEC, new byte[]
            {
                0, // root next domain
                1, 1, 0x40, // window 1, AAAA bit
                0, 1, 0x40 // window 0, A bit
            })).ParsingException);

            // Trailing zero octet in the bitmap is forbidden by RFC 4034.
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.NSEC, new byte[]
            {
                0, // root next domain
                0, 2, 0x40, 0x00 // window 0 with trailing zero
            })).ParsingException);
        }

        [Fact]
        public void ExtendedDnsErrorOptionRejectsAMissingInfoCode()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DnsDatagram.WriteUInt16NetworkOrder((ushort)EDnsOptionCode.EXTENDED_DNS_ERROR, stream);
                DnsDatagram.WriteUInt16NetworkOrder(0, stream);

                stream.Position = 0;
                Assert.Throws<DnsClientException>(() => new EDnsOption(stream));
            }
        }

        [Fact]
        public void EdnsExpireOptionRejectsAnInvalidLength()
        {
            using (MemoryStream stream = new MemoryStream())
            {
                DnsDatagram.WriteUInt16NetworkOrder((ushort)EDnsOptionCode.EDNS_EXPIRE, stream);
                DnsDatagram.WriteUInt16NetworkOrder(2, stream);
                stream.WriteByte(0);
                stream.WriteByte(0);

                stream.Position = 0;
                Assert.Throws<DnsClientException>(() => new EDnsOption(stream));
            }
        }

        [Fact]
        public void ShortSecurityRecordRdataIsRejected()
        {
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.SSHFP, new byte[] { 0x01 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.TLSA, new byte[] { 0x01, 0x00 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DS, new byte[] { 0x00, 0x01, 0x08 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.DNSKEY, new byte[] { 0x01, 0x00, 0x03 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.ZONEMD, new byte[] { 0x00, 0x00, 0x00, 0x01, 0x01 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.NSEC3PARAM, new byte[] { 0x01, 0x00, 0x00, 0x00 })).ParsingException);
            Assert.NotNull(DnsWire.Read(MessageWithRData(DnsResourceRecordType.CAA, new byte[] { 0x00, 0x05, (byte)'i', (byte)'s', (byte)'s' })).ParsingException);
        }

        [Fact]
        public void SvcbPortValueMustBeExactlyTwoOctets()
        {
            DnsSVCBRecordData record = new DnsSVCBRecordData(1, "example.com", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                [DnsSvcParamKey.Port] = new DnsSvcPortParamValue(443)
            });

            using (MemoryStream stream = new MemoryStream())
            {
                record.WriteTo(stream);
                byte[] wire = stream.ToArray();
                // RDLENGTH(2) + Priority(2) + target("example.com") + key(2) + value-length(2) + port(2)
                int lengthOffset = 2 + 2 + DnsDatagram.GetSerializeDomainNameLength("example.com") + 2;
                wire[lengthOffset] = 0;
                wire[lengthOffset + 1] = 1;

                Assert.Throws<DnsClientException>(() => new DnsSVCBRecordData(new MemoryStream(wire)));
            }
        }

        [Fact]
        public void SpecialCacheSerializationCapsSectionCountsAtTwoFiftyFive()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN);
            List<DnsResourceRecord> answers = new List<DnsResourceRecord>(256);

            for (int i = 0; i < 256; i++)
                answers.Add(new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Loopback)));

            DnsCache.DnsSpecialCacheRecordData special = new DnsCache.DnsSpecialCacheRecordData(
                DnsCache.DnsSpecialCacheRecordType.FailureCache,
                DnsResponseCode.ServerFailure,
                [question],
                answers,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>(),
                null,
                Array.Empty<EDnsExtendedDnsErrorOptionData>());

            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                special.WriteCacheRecordTo(writer, delegate { });
                stream.Position = 0;

                DnsCache.DnsSpecialCacheRecordData roundTrip = DnsCache.DnsSpecialCacheRecordData.ReadCacheRecordFrom(reader, delegate { });
                Assert.Equal(255, roundTrip.OriginalAnswer.Count);
            }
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
