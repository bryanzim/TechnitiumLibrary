using System;
using System.Collections.Generic;
using System.Reflection;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class Rfc8945TsigTests
    {
        [Fact]
        public void SignedRequestRoundTripVerifies()
        {
            TsigKey key = Key();
            DnsDatagram request = Query();
            DnsDatagram signed = DnsWire.RoundTrip(request.SignRequest(key, 300));

            bool verified = signed.VerifySignedRequest(Keys(key), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse);

            Assert.True(verified);
            Assert.Null(errorResponse);
            Assert.Equal("example.com", unsignedRequest.Question[0].Name);
            Assert.False(unsignedRequest.IsSigned);
        }

        [Fact]
        public void SignedResponseRoundTripVerifies()
        {
            TsigKey key = Key();
            DnsDatagram signedRequest = Query().SignRequest(key, 300);
            DnsDatagram response = new DnsDatagram(signedRequest.Identifier, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                signedRequest.Question,
                [new DnsResourceRecord("example.com", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))]);

            DnsDatagram signedResponse = DnsWire.RoundTrip(response.SignResponse(signedRequest, Keys(key)));

            bool verified = signedResponse.VerifySignedResponse(signedRequest, key, out DnsDatagram unsignedResponse, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

            Assert.True(verified);
            Assert.False(requestFailed);
            Assert.Equal(DnsResponseCode.NoError, rCode);
            Assert.Equal(DnsTsigError.NoError, error);
            Assert.Equal("example.com", unsignedResponse.Question[0].Name);
            Assert.Single(unsignedResponse.Answer);
        }

        [Fact]
        public void ChangedMacDoesNotVerify()
        {
            TsigKey key = Key();
            byte[] wire = DnsWire.Write(Query().SignRequest(key, 300));
            wire[wire.Length - 7] ^= 0xFF;

            DnsDatagram signed = DnsWire.Read(wire);
            bool verified = signed.VerifySignedRequest(Keys(key), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse);

            Assert.False(verified);
            Assert.Null(unsignedRequest);
            Assert.NotNull(errorResponse);
            Assert.Equal(DnsTsigError.BADSIG, errorResponse.TsigError);
        }

        [Theory]
        [InlineData(DnsClass.IN, 0u)]
        [InlineData(DnsClass.ANY, 1u)]
        public void TsigShellMustBeClassAnyAndTtlZero(DnsClass @class, uint ttl)
        {
            TsigKey key = Key();
            DnsDatagram signed = Query().SignRequest(key, 300);
            DnsResourceRecord oldTsig = signed.Additional[signed.Additional.Count - 1];
            DnsResourceRecord badShell = new DnsResourceRecord(oldTsig.Name, DnsResourceRecordType.TSIG, @class, ttl, oldTsig.RDATA);

            DnsDatagram tampered = new DnsDatagram(signed.Identifier, signed.IsResponse, signed.OPCODE, signed.AuthoritativeAnswer, signed.Truncation, signed.RecursionDesired, signed.RecursionAvailable, signed.AuthenticData, signed.CheckingDisabled, signed.RCODE, signed.Question, signed.Answer, signed.Authority, ReplaceLastAdditional(signed.Additional, badShell));

            Assert.False(DnsDatagram.IsValidTsigRecordShell(badShell));
            Assert.False(tampered.VerifySignedRequest(Keys(key), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse));
            Assert.Null(unsignedRequest);
            Assert.Equal(DnsResponseCode.FormatError, errorResponse.RCODE);
        }

        [Fact]
        public void BadKeyErrorResponseClearsRequestFlagsAndKeepsOptBeforeTsig()
        {
            TsigKey clientKey = new TsigKey("unknown.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            DnsDatagram signed = new DnsDatagram(0x4444, false, DnsOpcode.StandardQuery, false, true, true, false, true, true, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK).SignRequest(clientKey, 300);

            bool verified = signed.VerifySignedRequest(Keys(Key()), out _, out DnsDatagram errorResponse);

            Assert.False(verified);
            Assert.Equal(DnsTsigError.BADKEY, errorResponse.TsigError);
            Assert.False(errorResponse.Truncation);
            Assert.False(errorResponse.AuthenticData);
            Assert.False(errorResponse.RecursionAvailable);
            Assert.True(errorResponse.CheckingDisabled);
            Assert.NotNull(errorResponse.EDNS);
            Assert.True(errorResponse.DnssecOk);
            Assert.Equal(DnsResourceRecordType.OPT, errorResponse.Additional[0].Type);
            Assert.Equal(DnsResourceRecordType.TSIG, errorResponse.Additional[errorResponse.Additional.Count - 1].Type);
            AssertServerTimeSigned(errorResponse);
        }

        [Fact]
        public void BadSigErrorResponseUsesServerTimeSigned()
        {
            TsigKey key = Key();
            byte[] wire = DnsWire.Write(Query().SignRequest(key, 300));
            wire[wire.Length - 7] ^= 0xFF;

            Assert.False(DnsWire.Read(wire).VerifySignedRequest(Keys(key), out _, out DnsDatagram errorResponse));
            Assert.Equal(DnsTsigError.BADSIG, errorResponse.TsigError);
            AssertServerTimeSigned(errorResponse);
        }

        [Fact]
        public void BadTimeErrorResponseUsesClientTimeSignedAndServerOtherData()
        {
            TsigKey key = Key();
            DnsDatagram request = Query();
            ulong oldTime = (ulong)(DateTime.UtcNow.AddHours(-2) - DateTime.UnixEpoch).TotalSeconds;
            MethodInfo method = typeof(DnsDatagram).GetMethod("ComputeTsigRequestMac", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(method);
            byte[] mac = Assert.IsType<byte[]>(method.Invoke(request, [key.KeyName, key.AlgorithmName, oldTime, (ushort)300, DnsTsigError.NoError, Array.Empty<byte>(), key.SharedSecret, 0]));
            DnsDatagram signed = DnsWire.RoundTrip(new DnsDatagram(request.Identifier, false, request.OPCODE, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, null, null, [
                new DnsResourceRecord(key.KeyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0, new DnsTSIGRecordData(key.AlgorithmName, oldTime, 300, mac, request.Identifier, DnsTsigError.NoError, Array.Empty<byte>()))
            ]));

            Assert.False(signed.VerifySignedRequest(Keys(key), out _, out DnsDatagram errorResponse));
            Assert.Equal(DnsTsigError.BADTIME, errorResponse.TsigError);
            Assert.True(errorResponse.IsSigned);

            DnsTSIGRecordData tsig = (DnsTSIGRecordData)errorResponse.Additional[errorResponse.Additional.Count - 1].RDATA;
            Assert.Equal(oldTime, tsig.TimeSigned);
            Assert.Equal(6, tsig.OtherData.Length);
            ulong now = (ulong)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds;
            Assert.InRange(ReadUInt48(tsig.OtherData), now - 5, now + 5);
        }

        static void AssertServerTimeSigned(DnsDatagram errorResponse)
        {
            DnsTSIGRecordData tsig = (DnsTSIGRecordData)errorResponse.Additional[errorResponse.Additional.Count - 1].RDATA;
            ulong now = (ulong)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds;
            Assert.InRange(tsig.TimeSigned, now - 5, now + 5);
        }

        static ulong ReadUInt48(byte[] data)
        {
            return ((ulong)data[0] << 40) | ((ulong)data[1] << 32) | ((ulong)data[2] << 24) | ((ulong)data[3] << 16) | ((ulong)data[4] << 8) | data[5];
        }

        [Fact]
        public void MultiMessageAxfrResponseMacChainVerifies()
        {
            TsigKey key = Key();
            DnsDatagram signedRequest = DnsWire.RoundTrip(AxfrQuery().SignRequest(key, 300));
            DnsDatagram signed = RoundTripChain(LargeAxfr(signedRequest).Split().SignResponse(signedRequest, Keys(key)));

            Assert.NotNull(signed.NextDatagram);
            Assert.True(signed.IsSigned);
            Assert.True(signed.NextDatagram.IsSigned);

            bool verified = signed.VerifySignedResponse(signedRequest, key, out DnsDatagram unsignedResponse, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

            Assert.True(verified);
            Assert.False(requestFailed);
            Assert.Equal(DnsResponseCode.NoError, rCode);
            Assert.Equal(DnsTsigError.NoError, error);
            Assert.NotNull(unsignedResponse.NextDatagram);
            Assert.False(unsignedResponse.IsSigned);
            Assert.False(unsignedResponse.NextDatagram.IsSigned);
        }

        [Fact]
        public void MultiMessageAxfrBrokenNextMacIsBadSig()
        {
            TsigKey key = Key();
            DnsDatagram signedRequest = DnsWire.RoundTrip(AxfrQuery().SignRequest(key, 300));
            DnsDatagram signed = LargeAxfr(signedRequest).Split().SignResponse(signedRequest, Keys(key));
            Assert.NotNull(signed.NextDatagram);

            byte[] nextWire = DnsWire.Write(signed.NextDatagram);
            nextWire[nextWire.Length - 7] ^= 0xff;

            DnsDatagram tampered = DnsWire.RoundTrip(signed);
            tampered.NextDatagram = DnsWire.Read(nextWire);

            bool verified = tampered.VerifySignedResponse(signedRequest, key, out _, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

            Assert.False(verified);
            Assert.False(requestFailed);
            Assert.Equal(DnsResponseCode.NotAuth, rCode);
            Assert.Equal(DnsTsigError.BADSIG, error);
        }

        [Fact]
        public void MultiMessageAxfrKeepsUnsignedIntermediatesAfterVerify()
        {
            TsigKey key = Key();
            DnsDatagram signedRequest = DnsWire.RoundTrip(AxfrQuery().SignRequest(key, 300));

            DnsDatagram first = AxfrMessage(signedRequest, [
                new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60)),
                new DnsResourceRecord("a.example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("first"))
            ]);
            DnsDatagram middle = AxfrMessage(signedRequest, [
                new DnsResourceRecord("b.example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("middle"))
            ]);
            DnsDatagram last = AxfrMessage(signedRequest, [
                new DnsResourceRecord("c.example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("last")),
                new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60))
            ]);

            DnsDatagram signedFirst = DnsWire.RoundTrip(first.SignResponse(signedRequest, Keys(key)));
            DnsTSIGRecordData firstTsig = (DnsTSIGRecordData)signedFirst.Additional[signedFirst.Additional.Count - 1].RDATA;
            DnsDatagram wireMiddle = DnsWire.RoundTrip(middle);
            DnsDatagram wireLast = DnsWire.RoundTrip(last);

            ulong timeSigned = firstTsig.TimeSigned;
            ushort fudge = firstTsig.Fudge;
            byte[] lastMac = ComputeNextResponseMac(firstTsig, [wireMiddle, wireLast], timeSigned, fudge, key.SharedSecret);
            DnsDatagram signedLast = DnsWire.RoundTrip(new DnsDatagram(signedRequest.Identifier, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, wireLast.Question, wireLast.Answer, null, [
                new DnsResourceRecord(key.KeyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0, new DnsTSIGRecordData(key.AlgorithmName, timeSigned, fudge, lastMac, signedRequest.Identifier, DnsTsigError.NoError, Array.Empty<byte>()))
            ]));

            DnsDatagram chain = signedFirst;
            chain.NextDatagram = wireMiddle;
            chain.NextDatagram.NextDatagram = signedLast;

            bool verified = chain.VerifySignedResponse(signedRequest, key, out DnsDatagram unsigned, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

            Assert.True(verified);
            Assert.False(requestFailed);
            Assert.Equal(DnsResponseCode.NoError, rCode);
            Assert.Equal(DnsTsigError.NoError, error);
            Assert.NotNull(unsigned.NextDatagram);
            Assert.NotNull(unsigned.NextDatagram.NextDatagram);
            Assert.Null(unsigned.NextDatagram.NextDatagram.NextDatagram);
            Assert.False(unsigned.NextDatagram.IsSigned);
            Assert.Equal("middle", ((DnsTXTRecordData)DnsTestFind(unsigned.NextDatagram.Answer, DnsResourceRecordType.TXT, "b.example.com").RDATA).GetText());
            Assert.Equal("last", ((DnsTXTRecordData)DnsTestFind(unsigned.NextDatagram.NextDatagram.Answer, DnsResourceRecordType.TXT, "c.example.com").RDATA).GetText());
        }

        static DnsDatagram AxfrMessage(DnsDatagram request, IReadOnlyList<DnsResourceRecord> answers)
        {
            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, answers);
        }

        static byte[] ComputeNextResponseMac(DnsTSIGRecordData priorTsig, IReadOnlyList<DnsDatagram> messages, ulong timeSigned, ushort fudge, string sharedSecret)
        {
            MethodInfo method = typeof(DnsDatagram).GetMethod("ComputeTsigNextResponseMac", BindingFlags.Static | BindingFlags.NonPublic);
            Assert.NotNull(method);
            return Assert.IsType<byte[]>(method.Invoke(null, [priorTsig, messages, timeSigned, fudge, sharedSecret, 0]));
        }

        static DnsResourceRecord DnsTestFind(IReadOnlyList<DnsResourceRecord> records, DnsResourceRecordType type, string name)
        {
            foreach (DnsResourceRecord record in records)
            {
                if ((record.Type == type) && record.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                    return record;
            }

            return null;
        }

        static DnsDatagram LargeAxfr(DnsDatagram request)
        {
            List<DnsResourceRecord> answers = new List<DnsResourceRecord>
            {
                new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60))
            };

            for (int i = 0; i < 120; i++)
                answers.Add(new DnsResourceRecord("h" + i + ".example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData(new string('x', 200))));

            answers.Add(new DnsResourceRecord("example.com", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, 60)));

            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, answers);
        }

        static DnsDatagram RoundTripChain(DnsDatagram first)
        {
            DnsDatagram head = null;
            DnsDatagram last = null;

            for (DnsDatagram current = first; current is not null; current = current.NextDatagram)
            {
                DnsDatagram parsed = DnsWire.RoundTrip(current);
                if (head is null)
                    head = parsed;
                else
                    last.NextDatagram = parsed;

                last = parsed;
            }

            return head;
        }

        static DnsDatagram Query()
        {
            return new DnsDatagram(0x2222, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }

        static IReadOnlyList<DnsResourceRecord> ReplaceLastAdditional(IReadOnlyList<DnsResourceRecord> additional, DnsResourceRecord replacement)
        {
            DnsResourceRecord[] records = new DnsResourceRecord[additional.Count];
            for (int i = 0; i < additional.Count - 1; i++)
                records[i] = additional[i];

            records[records.Length - 1] = replacement;
            return records;
        }

        static DnsDatagram AxfrQuery()
        {
            return new DnsDatagram(0x3333, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.AXFR, DnsClass.IN)]);
        }

        static TsigKey Key()
        {
            return new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
        }

        static IReadOnlyDictionary<string, TsigKey> Keys(TsigKey key)
        {
            return new Dictionary<string, TsigKey> { { key.KeyName, key } };
        }
    }
}
