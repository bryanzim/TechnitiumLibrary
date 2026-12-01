using System;
using System.Collections.Generic;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TsigMultiMessageTimeSignedTests
    {
        [Fact]
        public void EachLaterMessageUsesAFreshTimeSignedAndVerifiesPastFudge()
        {
            TsigKey key = new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> keys = new Dictionary<string, TsigKey> { { key.KeyName, key } };
            DnsDatagram signedRequest = DnsWire.RoundTrip(AxfrQuery().SignRequest(key, 300));

            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            int calls = 0;
            DnsDatagram.TsigUtcNowForTests = () => DateTime.UnixEpoch.AddSeconds(now + 1000 + (calls++ * 50));

            try
            {
                DnsDatagram third = Message(signedRequest, "third");
                DnsDatagram second = Message(signedRequest, "second");
                second.NextDatagram = third;
                DnsDatagram first = Message(signedRequest, "first");
                first.NextDatagram = second;

                DnsDatagram signed = first.SignResponse(signedRequest, keys);
                Assert.NotNull(signed.NextDatagram);
                Assert.NotNull(signed.NextDatagram.NextDatagram);

                ulong firstTime = Tsig(signed).TimeSigned;
                ulong secondTime = Tsig(signed.NextDatagram).TimeSigned;
                ulong thirdTime = Tsig(signed.NextDatagram.NextDatagram).TimeSigned;

                Assert.Equal(2, calls);
                Assert.Equal((ulong)(now + 1000), secondTime);
                Assert.Equal((ulong)(now + 1050), thirdTime);
                Assert.True(secondTime > firstTime + DnsDatagram.MaxTsigFudge);
                Assert.NotEqual(secondTime, thirdTime);

                DnsDatagram.TsigUtcNowForTests = null;
                DnsDatagram parsed = RoundTripChain(signed);
                MarkReceived(parsed);
                MarkReceived(parsed.NextDatagram);
                MarkReceived(parsed.NextDatagram.NextDatagram);

                bool verified = parsed.VerifySignedResponse(signedRequest, key, out DnsDatagram unsigned, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

                Assert.True(verified);
                Assert.False(requestFailed);
                Assert.Equal(DnsResponseCode.NoError, rCode);
                Assert.Equal(DnsTsigError.NoError, error);
                Assert.NotNull(unsigned.NextDatagram);
                Assert.NotNull(unsigned.NextDatagram.NextDatagram);
            }
            finally
            {
                DnsDatagram.TsigUtcNowForTests = null;
            }
        }

        [Fact]
        public void LaterMessageWithDifferentKeyNameFailsWithBadKey()
        {
            TsigKey key = new TsigKey("tsig.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> keys = new Dictionary<string, TsigKey> { { key.KeyName, key } };
            DnsDatagram signedRequest = DnsWire.RoundTrip(AxfrQuery().SignRequest(key, 300));

            DnsDatagram second = Message(signedRequest, "second");
            DnsDatagram first = Message(signedRequest, "first");
            first.NextDatagram = second;

            DnsDatagram signed = first.SignResponse(signedRequest, keys);
            // Rebuild the later message's TSIG with a different key name; follow-on MAC digest does not cover the key name.
            DnsDatagram tamperedNext = DnsWire.RoundTrip(signed.NextDatagram);
            DnsResourceRecord oldTsig = tamperedNext.Additional[tamperedNext.Additional.Count - 1];
            DnsTSIGRecordData oldData = (DnsTSIGRecordData)oldTsig.RDATA;
            DnsResourceRecord renamed = new DnsResourceRecord("other-key.example", DnsResourceRecordType.TSIG, oldTsig.Class, oldTsig.TTL, oldData);
            List<DnsResourceRecord> additional = new List<DnsResourceRecord>();
            for (int i = 0; i < tamperedNext.Additional.Count - 1; i++)
                additional.Add(tamperedNext.Additional[i]);
            additional.Add(renamed);
            DnsDatagram renamedNext = new DnsDatagram(tamperedNext.Identifier, true, tamperedNext.OPCODE, tamperedNext.AuthoritativeAnswer, tamperedNext.Truncation, tamperedNext.RecursionDesired, tamperedNext.RecursionAvailable, tamperedNext.AuthenticData, tamperedNext.CheckingDisabled, tamperedNext.RCODE, tamperedNext.Question, tamperedNext.Answer, tamperedNext.Authority, additional);

            DnsDatagram chain = DnsWire.RoundTrip(signed);
            chain.NextDatagram = renamedNext;
            MarkReceived(chain);
            MarkReceived(renamedNext);

            bool verified = chain.VerifySignedResponse(signedRequest, key, out _, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

            Assert.False(verified);
            Assert.False(requestFailed);
            Assert.Equal(DnsResponseCode.NotAuth, rCode);
            Assert.Equal(DnsTsigError.BADKEY, error);
        }

        static void MarkReceived(DnsDatagram message)
        {
            message.MarkReceivedAtUtc(DateTime.UnixEpoch.AddSeconds(Tsig(message).TimeSigned));
        }

        static DnsTSIGRecordData Tsig(DnsDatagram message)
        {
            return (DnsTSIGRecordData)message.Additional[message.Additional.Count - 1].RDATA;
        }

        static DnsDatagram Message(DnsDatagram request, string label)
        {
            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question,
                [new DnsResourceRecord(label + ".example.com", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData(label))]);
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

        static DnsDatagram AxfrQuery()
        {
            return new DnsDatagram(0x3333, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.AXFR, DnsClass.IN)]);
        }
    }
}
