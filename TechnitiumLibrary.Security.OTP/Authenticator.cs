/*
Technitium Library
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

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
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Threading;

namespace TechnitiumLibrary.Security.OTP
{
    //HOTP: An HMAC-Based One-Time Password Algorithm
    //https://datatracker.ietf.org/doc/rfc4226/

    //TOTP: Time-Based One-Time Password Algorithm 
    //https://datatracker.ietf.org/doc/rfc6238/

    public class Authenticator : IDisposable
    {
        #region variables

        readonly AuthenticatorKeyUri _keyUri;
        readonly byte[] _key;
        long _lastAcceptedStep = -1;
        bool _disposed;

        #endregion

        #region constructor

        public Authenticator(AuthenticatorKeyUri keyUri, long lastAcceptedStep = -1)
        {
            if (!keyUri.Type.Equals("totp", StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException($"The authenticator key URI type '{keyUri.Type}' is not supported.");

            if (lastAcceptedStep < -1)
                throw new ArgumentOutOfRangeException(nameof(lastAcceptedStep));

            _keyUri = keyUri;
            _key = Base32.FromBase32String(_keyUri.Secret);
            _lastAcceptedStep = lastAcceptedStep;
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            if (_disposed)
                return;

            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
            GC.SuppressFinalize(this);
        }

        #endregion

        #region private

        private static string HOTP(byte[] k, long c, int digits = 6, string algorithm = "SHA1")
        {
            HMAC? hmac = null;
            try
            {
                int outLength;

                switch (algorithm.ToUpperInvariant())
                {
                    case "SHA1":
                        hmac = new HMACSHA1(k);
                        outLength = SHA1.HashSizeInBytes;
                        break;

                    case "SHA256":
                        hmac = new HMACSHA256(k);
                        outLength = SHA256.HashSizeInBytes;
                        break;

                    case "SHA512":
                        hmac = new HMACSHA512(k);
                        outLength = SHA512.HashSizeInBytes;
                        break;

                    default:
                        throw new NotSupportedException("Hash algorithm is not supported: " + algorithm);
                }

                Span<byte> bc = stackalloc byte[8];
                BinaryPrimitives.WriteInt64BigEndian(bc, c);

                Span<byte> hs = stackalloc byte[outLength];

                if (!hmac.TryComputeHash(bc, hs, out _))
                    throw new InvalidOperationException();

                int offset = hs[hs.Length - 1] & 0xf;
                int code = (hs[offset] & 0x7f) << 24 | hs[offset + 1] << 16 | hs[offset + 2] << 8 | hs[offset + 3];

                return (code % (int)Math.Pow(10, digits)).ToString().PadLeft(digits, '0');
            }
            finally
            {
                hmac?.Dispose();
            }
        }

        private static string TOTP(byte[] k, DateTime dateTime, int t0 = 0, int period = 30, int digits = 6, string algorithm = "SHA1")
        {
            return HOTP(k, GetStep(dateTime, t0, period), digits, algorithm);
        }

        internal static long GetStep(DateTime dateTime, int t0 = 0, int period = 30)
        {
            if (period <= 0)
                throw new ArgumentOutOfRangeException(nameof(period), "TOTP period must be greater than zero.");

            if (dateTime.Kind == DateTimeKind.Local)
                dateTime = dateTime.ToUniversalTime();

            return (long)Math.Floor(((dateTime - DateTime.UnixEpoch).TotalSeconds - t0) / period);
        }

        #endregion

        #region public

        public string GetTOTP()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return GetTOTP(DateTime.UtcNow);
        }

        public string GetTOTP(DateTime dateTime)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return TOTP(_key, dateTime, 0, _keyUri.Period, _keyUri.Digits, _keyUri.Algorithm);
        }

        // Default fudge is one period on each side. Cap at MaxTotpFudge so callers cannot open a multi-minute window.
        public const byte MaxTotpFudge = 2;

        [Obsolete("Use TryValidateTOTP, which consumes the matched step to prevent replay.")]
        public bool IsTOTPValid(string totp, byte fudge = 1)
        {
            return TryValidateTOTP(totp, out _, fudge);
        }

        // RFC 6238 §5.2: a successful step must not be accepted again.
        public bool TryValidateTOTP(string totp, out long matchedStep, byte fudge = 1)
        {
            if (!TryMatchTotp(totp, out matchedStep, fudge))
                return false;

            return AcceptStep(matchedStep);
        }

        bool TryMatchTotp(string totp, out long matchedStep, byte fudge)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            matchedStep = -1;

            if (fudge > MaxTotpFudge)
                fudge = MaxTotpFudge;

            if (totp is null)
                return false;

            // Reject oversized input before allocating; valid codes are exactly Digits long.
            if (totp.Length != _keyUri.Digits)
                return false;

            DateTime utcNow = DateTime.UtcNow;
            int period = _keyUri.Period;
            ReadOnlySpan<byte> presented = System.Text.Encoding.ASCII.GetBytes(totp);

            // Prefer the current step, then past steps, then future ones so a +fudge match cannot
            // advance the replay floor past "now" and lock out the legitimate current code.
            if (TryMatchStep(utcNow, presented, out matchedStep))
                return true;

            for (int i = 1; i <= fudge; i++)
            {
                if (TryMatchStep(utcNow.AddSeconds(-(i * period)), presented, out matchedStep))
                    return true;
            }

            for (int i = 1; i <= fudge; i++)
            {
                if (TryMatchStep(utcNow.AddSeconds(i * period), presented, out matchedStep))
                    return true;
            }

            return false;
        }

        bool TryMatchStep(DateTime dateTime, ReadOnlySpan<byte> presented, out long step)
        {
            step = GetStep(dateTime, 0, _keyUri.Period);
            string expected = HOTP(_key, step, _keyUri.Digits, _keyUri.Algorithm);
            return FixedTimeCodeEquals(expected, presented);
        }

        bool AcceptStep(long step)
        {
            // Record the real matched step so a future-window code cannot be accepted again when that step becomes "now".
            // TryMatchTotp prefers the current step first, so a legitimate present code is still chosen over a future one.
            while (true)
            {
                long current = Interlocked.Read(ref _lastAcceptedStep);
                if (step <= current)
                    return false;

                if (Interlocked.CompareExchange(ref _lastAcceptedStep, step, current) == current)
                    return true;
            }
        }

        public void SeedLastAcceptedStep(long step)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (step < -1)
                throw new ArgumentOutOfRangeException(nameof(step));

            // Monotonic: never lower the replay floor (would re-open used codes).
            while (true)
            {
                long current = Interlocked.Read(ref _lastAcceptedStep);
                if (step <= current)
                    return;

                if (Interlocked.CompareExchange(ref _lastAcceptedStep, step, current) == current)
                    return;
            }
        }

        static bool FixedTimeCodeEquals(string expected, ReadOnlySpan<byte> presented)
        {
            ReadOnlySpan<byte> expectedBytes = System.Text.Encoding.ASCII.GetBytes(expected);
            bool lengthEqual = expectedBytes.Length == presented.Length;
            if (expectedBytes.Length == 0)
                return lengthEqual;

            // Compare only Digits-sized buffers so presented length cannot grow the stackalloc.
            Span<byte> right = stackalloc byte[expectedBytes.Length];
            right.Clear();
            if (presented.Length >= expectedBytes.Length)
                presented.Slice(0, expectedBytes.Length).CopyTo(right);
            else
                presented.CopyTo(right);

            return CryptographicOperations.FixedTimeEquals(expectedBytes, right) & lengthEqual;
        }

        #endregion

        #region properties

        public AuthenticatorKeyUri KeyUri
        { get { return _keyUri; } }

        public long LastAcceptedStep
        { get { return _lastAcceptedStep; } }

        #endregion
    }
}
