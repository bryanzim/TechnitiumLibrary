using System;
using System.Collections.Generic;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class TsigVerifiedKeyNameTests
    {
        static DnsDatagram Query()
        {
            return new DnsDatagram(0x2222, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
        }

        static TsigKey Key(string name = "tsig.example")
        {
            return new TsigKey(name, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
        }

        static IReadOnlyDictionary<string, TsigKey> Keys(TsigKey key)
        {
            return new Dictionary<string, TsigKey> { { key.KeyName, key } };
        }

        [Fact]
        public void VerifiedRequestReportsTheConfiguredKeyName()
        {
            TsigKey key = Key();
            DnsDatagram signed = DnsWire.RoundTrip(Query().SignRequest(key, 300));

            Assert.True(signed.VerifySignedRequest(Keys(key), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse, out string verifiedKeyName));

            Assert.Null(errorResponse);
            Assert.Equal(key.KeyName, verifiedKeyName);
            Assert.False(unsignedRequest.IsSigned);
            Assert.Null(unsignedRequest.TsigKeyName); //stripped request does not carry the wire name any more
        }

        [Fact]
        public void UnknownKeyNameIsReadableOnTheWireButNeverVerified()
        {
            TsigKey attackerKey = Key("attacker.example");
            DnsDatagram signed = DnsWire.RoundTrip(Query().SignRequest(attackerKey, 300));

            Assert.Equal("attacker.example", signed.TsigKeyName); //unverified wire value

            Assert.False(signed.VerifySignedRequest(Keys(Key()), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse, out string verifiedKeyName));

            Assert.Null(unsignedRequest);
            Assert.NotNull(errorResponse);
            Assert.Equal(DnsTsigError.BADKEY, errorResponse.TsigError);
            Assert.Null(verifiedKeyName);
        }

        [Fact]
        public void KnownKeyNameWithForgedMacIsNeverVerified()
        {
            TsigKey key = Key();
            byte[] wire = DnsWire.Write(Query().SignRequest(key, 300));
            wire[wire.Length - 7] ^= 0xFF;

            DnsDatagram forged = DnsWire.Read(wire);
            Assert.Equal(key.KeyName, forged.TsigKeyName); //unverified wire value matches a configured key name

            Assert.False(forged.VerifySignedRequest(Keys(key), out DnsDatagram unsignedRequest, out DnsDatagram errorResponse, out string verifiedKeyName));

            Assert.Null(unsignedRequest);
            Assert.NotNull(errorResponse);
            Assert.Null(verifiedKeyName);
        }

        [Fact]
        public void UnsignedRequestHasNoKeyNameAndCannotBeVerified()
        {
            DnsDatagram unsigned = DnsWire.RoundTrip(Query());

            Assert.False(unsigned.IsSigned);
            Assert.Null(unsigned.TsigKeyName);
            Assert.Throws<InvalidOperationException>(() => unsigned.VerifySignedRequest(Keys(Key()), out _, out _, out _));
        }
    }
}
