using System;
using System.Diagnostics;
using System.Security.Cryptography;
using TechnitiumLibrary.Net.Dns.Dnssec;
using Xunit;
using Xunit.Abstractions;

namespace TechnitiumLibrary.Net.Tests
{
    public sealed class ZzTmpRsaExpTests
    {
        readonly ITestOutputHelper _o;
        public ZzTmpRsaExpTests(ITestOutputHelper o) { _o = o; }

        [Fact]
        public void HugeExponent()
        {
            foreach (int expLen in new[] { 3, 512, 8192, 65535 })
            {
                byte[] exp = new byte[expLen];
                RandomNumberGenerator.Fill(exp);
                exp[0] |= 0x80; exp[expLen - 1] |= 1;
                byte[] mod = new byte[384];
                RandomNumberGenerator.Fill(mod);
                mod[0] |= 0x80; mod[383] |= 1;

                byte[] raw = new byte[3 + expLen + mod.Length];
                raw[1] = (byte)(expLen >> 8); raw[2] = (byte)expLen;
                Buffer.BlockCopy(exp, 0, raw, 3, expLen);
                Buffer.BlockCopy(mod, 0, raw, 3 + expLen, mod.Length);
                if (expLen < 256) { raw = new byte[1 + expLen + mod.Length]; raw[0] = (byte)expLen; Buffer.BlockCopy(exp, 0, raw, 1, expLen); Buffer.BlockCopy(mod, 0, raw, 1 + expLen, mod.Length); }

                Stopwatch sw = Stopwatch.StartNew();
                string res;
                try
                {
                    DnssecRsaPublicKey k = new DnssecRsaPublicKey(raw);
                    bool ok = k.IsSignatureValid(new byte[32], new byte[384], HashAlgorithmName.SHA256);
                    res = "returned " + ok;
                }
                catch (Exception ex) { res = ex.GetType().Name + ": " + ex.Message; }
                _o.WriteLine($"expLen={expLen} {sw.ElapsedMilliseconds}ms {res}");
            }
        }
    }
}
