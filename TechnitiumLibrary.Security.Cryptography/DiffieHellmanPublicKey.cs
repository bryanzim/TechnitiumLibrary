/*
Technitium Library
Copyright (C) 2019  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Security.Cryptography
{
    public class DiffieHellmanPublicKey
    {
        #region variables

        readonly DiffieHellmanGroupType _group;
        readonly int _keySize;
        readonly BigInteger _p;
        readonly BigInteger _g;
        readonly BigInteger _x;
        readonly bool _customModulusValidated;

        #endregion

        #region constructor

        public DiffieHellmanPublicKey(DiffieHellmanGroupType group, BigInteger x)
        {
            _group = group;
            _x = x;

            DiffieHellmanGroup dhg = DiffieHellmanGroup.GetGroup(group);
            _keySize = dhg.KeySize;
            _p = dhg.P;
            _g = dhg.G;
            _customModulusValidated = true;

            VerifyPublicKey(_keySize, _p, _g, x);
        }

        public DiffieHellmanPublicKey(int keySize, BigInteger p, BigInteger g, BigInteger x)
            : this(keySize, p, g, x, modulusAlreadyValidated: false)
        { }

        // modulusAlreadyValidated lets DiffieHellman.GetPublicKey reuse a custom group it validated in its
        // constructor instead of repeating the Miller-Rabin work.
        internal DiffieHellmanPublicKey(int keySize, BigInteger p, BigInteger g, BigInteger x, bool modulusAlreadyValidated)
        {
            _x = x;

            if (DiffieHellmanGroup.TryGetBuiltInGroup(p, g, out DiffieHellmanGroup dhg))
            {
                _group = dhg.Group;
                _keySize = dhg.KeySize;
                _p = dhg.P;
                _g = dhg.G;
            }
            else
            {
                _group = DiffieHellmanGroupType.None;
                _keySize = keySize;
                _p = p;
                _g = g;

                // Cheap shape/x checks before any Miller-Rabin work on a peer-supplied modulus.
                EnsurePublicKeyRange(_keySize, _p, _x);

                if (!modulusAlreadyValidated)
                    EnsureStrongCustomModulus(_keySize, _p, _g);
            }

            _customModulusValidated = true;
            VerifyPublicKey(_keySize, _p, _g, _x);
        }

        public DiffieHellmanPublicKey(byte[] publicKey)
            : this(publicKey, validateCustomModulus: true)
        { }

        // When validateCustomModulus is false, callers must compare P/G to a trusted local group
        // before using the key so an attacker cannot force expensive Miller-Rabin work.
        internal DiffieHellmanPublicKey(byte[] publicKey, bool validateCustomModulus)
        {
            using (MemoryStream mS = new MemoryStream(publicKey, false))
            {
                BinaryReader bR = new BinaryReader(mS);

                if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "DH")
                    throw new InvalidDataException("Invalid DiffieHellmanPublicKey data format.");

                switch (bR.ReadByte()) //version
                {
                    case 3:
                        _group = (DiffieHellmanGroupType)bR.ReadByte();

                        if (_group == DiffieHellmanGroupType.None)
                        {
                            _keySize = bR.ReadInt32();
                            _p = ReadPositiveNumber(bR.ReadBuffer());
                            _g = ReadPositiveNumber(bR.ReadBuffer());
                            _x = ReadPositiveNumber(bR.ReadBuffer());

                            if (DiffieHellmanGroup.TryGetBuiltInGroup(_p, _g, out DiffieHellmanGroup dhg))
                            {
                                // Exact RFC 3526 parameters: use the trusted built-in group and skip primality testing.
                                _group = dhg.Group;
                                _keySize = dhg.KeySize;
                                _customModulusValidated = true;
                            }
                            else if (validateCustomModulus)
                            {
                                // Cheap shape/x checks before any Miller-Rabin work on a peer-supplied modulus.
                                EnsurePublicKeyRange(_keySize, _p, _x);
                                EnsureStrongCustomModulus(_keySize, _p, _g);
                                _customModulusValidated = true;
                            }
                            else
                            {
                                EnsureCustomModulusShape(_keySize, _p, _g);
                            }
                        }
                        else
                        {
                            DiffieHellmanGroup dhg = DiffieHellmanGroup.GetGroup(_group);
                            _keySize = dhg.KeySize;
                            _p = dhg.P;
                            _g = dhg.G;
                            _x = ReadPositiveNumber(bR.ReadBuffer());
                            _customModulusValidated = true;
                        }

                        break;

                    default:
                        throw new InvalidDataException("DiffieHellmanPublicKey data format version not supported.");
                }
            }

            if (validateCustomModulus)
                VerifyPublicKey(_keySize, _p, _g, _x);
        }

        #endregion

        #region private

        internal static BigInteger ReadPositiveNumber(byte[] buffer)
        {
            if ((buffer is null) || (buffer.Length == 0))
                throw new InvalidDataException("Diffie-Hellman integer is empty.");

            if (buffer[buffer.Length - 1] == 0)
                return new BigInteger(buffer);

            byte[] buffer2 = new byte[buffer.Length + 1];
            Buffer.BlockCopy(buffer, 0, buffer2, 0, buffer.Length);
            return new BigInteger(buffer2);
        }

        // Wire-supplied custom groups are attacker-chosen, so keep the Miller-Rabin cost bounded.
        internal const int MaxCustomModulusBits = 4096;

        internal static void EnsureCustomModulusShape(int keySize, BigInteger p, BigInteger g)
        {
            if ((keySize < 2048) || (keySize > MaxCustomModulusBits) || (p.Sign <= 0) || p.IsEven || (p.GetBitLength() < 2048))
                throw new CryptoException("DiffieHellman custom group modulus must be an odd integer between 2048 and " + MaxCustomModulusBits + " bits.");

            if ((p.GetBitLength() > keySize) || (p.GetBitLength() > MaxCustomModulusBits))
                throw new CryptoException("DiffieHellman custom group modulus is longer than the key size.");

            BigInteger pm2 = p - 2;
            if ((g < 2) || (g > pm2))
                throw new CryptoException("DiffieHellman invalid public key parameter.");
        }

        internal static void EnsureStrongCustomModulus(int keySize, BigInteger p, BigInteger g)
        {
            EnsureCustomModulusShape(keySize, p, g);

            BigInteger q = (p - 1) >> 1;

            // A built-in RFC 3526 prime is a known safe prime, so only the generator needs checking
            // (shape already ensured 2 <= g <= p-2), whatever its value.
            if (DiffieHellmanGroup.TryGetBuiltInPrime(p, out _))
            {
                if (BigInteger.ModPow(g, q, p) != BigInteger.One)
                    throw new CryptoException("DiffieHellman generator must generate the prime-order subgroup.");

                return;
            }

            // Primality is a property of P alone. Cache safe primes by P; only the cheap subgroup check runs per generator.
            if (ValidatedSafePrimes.Contains(p))
            {
                if (BigInteger.ModPow(g, q, p) != BigInteger.One)
                    throw new CryptoException("DiffieHellman generator must generate the prime-order subgroup.");

                return;
            }

            // Rejected moduli are remembered so a peer cannot force repeated Miller-Rabin on the same bad P.
            if (RejectedCustomModuli.Contains(p))
                throw new CryptoException("DiffieHellman custom group modulus must be a safe prime.");

            // Cheap rejects (sieve + one base-2 round on q and p) do not consume the rate-limit budget, so
            // sieve-failing or trivially composite moduli cannot lock out legitimate new custom groups.
            if (!IsProbablePrimeQuick(q) || !IsProbablePrimeQuick(p))
            {
                RejectedCustomModuli.Add(p);
                throw new CryptoException("DiffieHellman custom group modulus must be a safe prime.");
            }

            BeginCustomGroupPrimalityWork();
            try
            {
                if (!IsProbablePrime(p) || !IsProbablePrime(q))
                {
                    RejectedCustomModuli.Add(p);
                    throw new CryptoException("DiffieHellman custom group modulus must be a safe prime.");
                }

                // P is a safe prime: remember it before the generator check so a bad g cannot force re-running Miller-Rabin.
                ValidatedSafePrimes.Add(p);

                if (BigInteger.ModPow(g, q, p) != BigInteger.One)
                    throw new CryptoException("DiffieHellman generator must generate the prime-order subgroup.");
            }
            finally
            {
                Interlocked.Decrement(ref _primalityChecksInFlight);
            }
        }

        // Bounded LRU of custom moduli that already passed the safe-prime check (keyed by P only).
        internal const int ValidatedCustomGroupCacheCapacity = 128;

        // Bounded LRU of custom moduli that failed primality; keyed by P only so every generator on a bad modulus is rejected cheaply.
        internal const int RejectedCustomModulusCacheCapacity = 256;

        // Caps how many full Miller-Rabin custom-group validations run per rolling second so cycling unique moduli cannot amplify CPU unboundedly.
        // Charged only after the cheap q check, so sieve-failing moduli cannot exhaust the budget.
        internal const int MaxCustomGroupPrimalityChecksPerSecond = 8;
        // Caps overlapping full validations so parallel peers cannot multiply the per-second CPU bound.
        internal const int MaxConcurrentCustomGroupPrimalityChecks = 2;
        // Caps sieve-passing base-2 Miller-Rabin rounds (the ModPow in IsProbablePrimeQuick) per rolling second.
        // Sieve rejects stay free; only candidates that reach ModPow are charged, so cheap rejects still cannot lock out legitimate groups.
        internal const int MaxCheapCustomGroupPrimalityChecksPerSecond = 64;
        static long _cheapPrimalityWindowStartTick;
        static int _cheapPrimalityChecksInWindow;
        static long _primalityWindowStartTick;
        static int _primalityChecksInWindow;
        static int _primalityChecksInFlight;

        sealed class ModulusCache
        {
            readonly object _lock = new object();
            readonly Dictionary<BigInteger, LinkedListNode<BigInteger>> _map = new Dictionary<BigInteger, LinkedListNode<BigInteger>>();
            readonly LinkedList<BigInteger> _order = new LinkedList<BigInteger>();
            readonly int _capacity;

            public ModulusCache(int capacity)
            {
                _capacity = capacity;
            }

            public bool Contains(BigInteger p)
            {
                lock (_lock)
                {
                    if (!_map.TryGetValue(p, out LinkedListNode<BigInteger> node))
                        return false;

                    _order.Remove(node);
                    _order.AddFirst(node);
                    return true;
                }
            }

            public void Add(BigInteger p)
            {
                lock (_lock)
                {
                    if (_map.ContainsKey(p))
                        return;

                    _map[p] = _order.AddFirst(p);

                    while (_map.Count > _capacity)
                    {
                        LinkedListNode<BigInteger> last = _order.Last;
                        _order.RemoveLast();
                        _map.Remove(last.Value);
                    }
                }
            }

            public int Count
            {
                get { lock (_lock) { return _map.Count; } }
            }

            public void Clear()
            {
                lock (_lock)
                {
                    _map.Clear();
                    _order.Clear();
                }
            }
        }

        static readonly ModulusCache ValidatedSafePrimes = new ModulusCache(ValidatedCustomGroupCacheCapacity);
        static readonly ModulusCache RejectedCustomModuli = new ModulusCache(RejectedCustomModulusCacheCapacity);

        // Atomically reserves an in-flight slot and a per-second budget entry before full Miller-Rabin.
        static void BeginCustomGroupPrimalityWork()
        {
            long now = Environment.TickCount64;
            lock (RejectedCustomModuli)
            {
                if (_primalityChecksInFlight >= MaxConcurrentCustomGroupPrimalityChecks)
                    throw new CryptoException("DiffieHellman custom group validation rate limit exceeded.");

                if ((now - _primalityWindowStartTick) >= 1000)
                {
                    _primalityWindowStartTick = now;
                    _primalityChecksInWindow = 0;
                }

                if (_primalityChecksInWindow >= MaxCustomGroupPrimalityChecksPerSecond)
                    throw new CryptoException("DiffieHellman custom group validation rate limit exceeded.");

                _primalityChecksInWindow++;
                _primalityChecksInFlight++;
            }
        }

        static void ChargeCheapPrimalityCheck()
        {
            long now = Environment.TickCount64;
            lock (RejectedCustomModuli)
            {
                if ((now - _cheapPrimalityWindowStartTick) >= 1000)
                {
                    _cheapPrimalityWindowStartTick = now;
                    _cheapPrimalityChecksInWindow = 0;
                }

                if (_cheapPrimalityChecksInWindow >= MaxCheapCustomGroupPrimalityChecksPerSecond)
                    throw new CryptoException("DiffieHellman custom group validation rate limit exceeded.");

                _cheapPrimalityChecksInWindow++;
            }
        }

        // Test seam for the per-second cheap (base-2) check budget.
        internal static bool TryChargeCheapPrimalityBudgetForTests()
        {
            try
            {
                ChargeCheapPrimalityCheck();
                return true;
            }
            catch (CryptoException)
            {
                return false;
            }
        }

        // Test seam for the per-second full-validation budget (charged only after the cheap q/p checks in production).
        internal static bool TryChargePrimalityBudgetForTests()
        {
            try
            {
                BeginCustomGroupPrimalityWork();
                Interlocked.Decrement(ref _primalityChecksInFlight);
                return true;
            }
            catch (CryptoException)
            {
                return false;
            }
        }

        internal static int ValidatedCustomGroupCacheCount
        { get { return ValidatedSafePrimes.Count; } }

        internal static int RejectedCustomModulusCacheCount
        { get { return RejectedCustomModuli.Count; } }

        internal static void ClearValidatedCustomGroupCache()
        {
            ValidatedSafePrimes.Clear();
            RejectedCustomModuli.Clear();

            lock (RejectedCustomModuli)
            {
                _primalityWindowStartTick = 0;
                _primalityChecksInWindow = 0;
                _cheapPrimalityWindowStartTick = 0;
                _cheapPrimalityChecksInWindow = 0;
            }

            Volatile.Write(ref _primalityChecksInFlight, 0);
        }

        // Cheap key-size and public-value range checks that must run before Miller-Rabin on custom groups.
        internal static void EnsurePublicKeyRange(int keySize, BigInteger p, BigInteger x)
        {
            if ((keySize - (p.ToByteArray().Length << 3)) > 32)
                throw new CryptoException("DiffieHellman invalid public key parameter.");

            BigInteger pm2 = p - 2;
            if ((x < 2) || (x > pm2))
                throw new CryptoException("DiffieHellman invalid public key parameter.");
        }

        internal static void VerifyPublicKey(int keySize, BigInteger p, BigInteger g, BigInteger x)
        {
            EnsurePublicKeyRange(keySize, p, x);

            BigInteger pm2 = p - 2;

            if ((g < 2) || (g > pm2))
                throw new CryptoException("DiffieHellman invalid public key parameter.");

            BigInteger q = (p - 1) >> 1;
            if (BigInteger.ModPow(x, q, p) != BigInteger.One)
                throw new CryptoException("DiffieHellman public key is not in the prime-order subgroup.");
        }

        static readonly int[] SmallPrimes = new int[]
        {
            3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
            53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
            101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
            151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
            211, 223, 227, 229, 233, 239, 241, 251
        };

        // Test seam: lets tests assert that trusted or already-validated groups skip Miller-Rabin.
        [ThreadStatic]
        internal static int PrimalityTestCount;

        // Single base-2 Miller-Rabin round after the small-prime sieve; used to reject composite q cheaply.
        static bool IsProbablePrimeQuick(BigInteger n)
        {
            PrimalityTestCount++;

            if (!PassesSmallPrimeSieve(n, out BigInteger d, out int s))
                return false;

            // The sieve is cheap; the ModPow below is not, so charge it against the per-second budget.
            ChargeCheapPrimalityCheck();

            return MillerRabinRound(n, d, s, witness: 2);
        }

        static bool IsProbablePrime(BigInteger n)
        {
            PrimalityTestCount++;

            if (!PassesSmallPrimeSieve(n, out BigInteger d, out int s))
                return false;

            for (int round = 0; round < 32; round++)
            {
                if (!MillerRabinRound(n, d, s, NextWitness(n)))
                    return false;
            }

            return true;
        }

        static bool PassesSmallPrimeSieve(BigInteger n, out BigInteger d, out int s)
        {
            d = BigInteger.Zero;
            s = 0;

            if (n < 2)
                return false;

            if (n.IsEven)
                return n == 2;

            foreach (int prime in SmallPrimes)
            {
                if (n == prime)
                {
                    d = n - 1;
                    s = 0;
                    while (d.IsEven)
                    {
                        d >>= 1;
                        s++;
                    }

                    return true;
                }

                if ((n % prime) == 0)
                    return false;
            }

            d = n - 1;
            s = 0;

            while (d.IsEven)
            {
                d >>= 1;
                s++;
            }

            return true;
        }

        static bool MillerRabinRound(BigInteger n, BigInteger d, int s, BigInteger witness)
        {
            BigInteger x = BigInteger.ModPow(witness, d, n);

            if ((x == BigInteger.One) || (x == (n - 1)))
                return true;

            for (int r = 1; r < s; r++)
            {
                x = BigInteger.ModPow(x, 2, n);

                if (x == (n - 1))
                    return true;

                if (x == BigInteger.One)
                    return false;
            }

            return false;
        }

        static BigInteger NextWitness(BigInteger n)
        {
            BigInteger range = n - 3;
            int byteLength = range.GetByteCount(true);
            int excessBits = (byteLength * 8) - (int)range.GetBitLength();
            byte[] buffer = new byte[byteLength];

            while (true)
            {
                RandomNumberGenerator.Fill(buffer);

                if (excessBits > 0)
                    buffer[0] &= (byte)(0xFF >> excessBits);

                BigInteger candidate = new BigInteger(buffer, true, true);
                if (candidate < range)
                    return candidate + 2;
            }
        }

        #endregion

        #region public

        public byte[] PublicKey()
        {
            using (MemoryStream mS = new MemoryStream(4096))
            {
                BinaryWriter bW = new BinaryWriter(mS);

                bW.Write(Encoding.ASCII.GetBytes("DH"));
                bW.Write((byte)3);

                bW.Write((byte)_group);

                switch (_group)
                {
                    case DiffieHellmanGroupType.RFC3526_GROUP14_2048BIT:
                    case DiffieHellmanGroupType.RFC3526_GROUP15_3072BIT:
                    case DiffieHellmanGroupType.RFC3526_GROUP16_4096BIT:
                        bW.WriteBuffer(_x.ToByteArray());
                        break;

                    default:
                        bW.Write(_keySize);
                        bW.WriteBuffer(_p.ToByteArray());
                        bW.WriteBuffer(_g.ToByteArray());
                        bW.WriteBuffer(_x.ToByteArray());
                        break;
                }

                return mS.ToArray();
            }
        }

        #endregion

        #region properties

        public DiffieHellmanGroupType Group
        { get { return _group; } }

        public int KeySize
        { get { return _keySize; } }

        public BigInteger P
        { get { return _p; } }

        public BigInteger G
        { get { return _g; } }

        public BigInteger X
        { get { return _x; } }

        // True when P/G is a built-in group or passed the safe-prime check; false only for keys parsed
        // with validateCustomModulus: false, which must not be used beyond comparison to a trusted group.
        internal bool CustomModulusValidated
        { get { return _customModulusValidated; } }

        #endregion
    }
}
