using System;
using System.Collections.Generic;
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
