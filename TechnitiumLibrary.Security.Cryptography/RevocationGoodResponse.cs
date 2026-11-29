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
using System.IO;
using System.Text;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Security.Cryptography
{
    /// <summary>
    /// A signed "not revoked" assertion for one certificate serial number, produced by the certificate's issuer at a
    /// specific time. Unlike the removed unsigned status 0 response, it is authenticated by the issuer key and is only
    /// accepted while it is fresh, so a network attacker cannot fabricate or indefinitely replay a "good" answer.
    /// </summary>
    public sealed class RevocationGoodResponse
    {
        #region variables

        // Server status byte that precedes this payload in a revocation response (0 = unsigned/rejected, 1 = revoked).
        internal const byte ResponseStatus = 2;

        // Longest accepted age of an assertion. Short on purpose: an assertion can be replayed until it expires.
        public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromHours(1);

        // Tolerated clock skew for assertions that appear to come from the future.
        public static readonly TimeSpan MaxClockSkew = TimeSpan.FromMinutes(5);

        // Keeps the signed message shorter than any revocation message that starts with the domain separator byte (see GetHash).
        internal const int MaxSerialLength = 200;

        const byte FormatVersion1 = 1;
        const byte DomainSeparator = 0xFF;

        static readonly DateTime _epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        readonly byte _formatVersion;
        readonly string _serialNumber;
        readonly DateTime _producedOnUTC;
        readonly byte[] _signature;
        readonly string _hashAlgo;

        #endregion

        #region constructor

        public RevocationGoodResponse(Certificate certToVouchFor, string hashAlgo, AsymmetricCryptoKey privateKey)
            : this(certToVouchFor, hashAlgo, privateKey, DateTime.UtcNow)
        { }

        internal RevocationGoodResponse(Certificate certToVouchFor, string hashAlgo, AsymmetricCryptoKey privateKey, DateTime producedOnUTC)
        {
            ArgumentNullException.ThrowIfNull(certToVouchFor);
            ArgumentNullException.ThrowIfNull(privateKey);

            _formatVersion = FormatVersion1;
            _serialNumber = certToVouchFor.SerialNumber;
            _producedOnUTC = _epoch.AddSeconds(ToUnixSeconds(producedOnUTC));
            _hashAlgo = hashAlgo;
            _signature = privateKey.Sign(GetHash(_formatVersion, hashAlgo, _serialNumber, _producedOnUTC), hashAlgo);
        }

        public RevocationGoodResponse(Stream s)
        {
            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "RG")
                throw new InvalidCertificateException("Invalid revocation not-revoked response format.");

            _formatVersion = bR.ReadByte();
            if (_formatVersion != FormatVersion1)
                throw new InvalidCertificateException("Revocation not-revoked response version not supported.");

            _serialNumber = Encoding.UTF8.GetString(bR.ReadExactBytes(bR.ReadByte()));
            _producedOnUTC = _epoch.AddSeconds(bR.ReadUInt64());
            _signature = bR.ReadExactBytes(bR.ReadUInt16());
            _hashAlgo = Encoding.ASCII.GetString(bR.ReadExactBytes(bR.ReadByte()));
        }

        #endregion

        #region private

        static ulong ToUnixSeconds(DateTime utc)
        {
            return Convert.ToUInt64((utc - _epoch).TotalSeconds);
        }

        static byte[] GetHash(byte version, string hashAlgorithm, string serialNumber, DateTime producedOnUTC)
        {
            byte[] serialBytes = Encoding.UTF8.GetBytes(serialNumber);
            if (serialBytes.Length > MaxSerialLength)
                throw new CryptoException("Certificate serial number is too long for a not-revoked response.");

            using (MemoryStream mS = new MemoryStream())
            {
                BinaryWriter bW = new BinaryWriter(mS);

                // A revocation message starts with its serial length. 0xFF would imply a 255 byte serial and a
                // 264 byte message, which this (at most 216 byte) message can never reach, so the two are never ambiguous.
                bW.Write(DomainSeparator);
                bW.Write(Encoding.ASCII.GetBytes("RGOOD"));
                bW.Write(version);
                bW.Write(Convert.ToByte(serialBytes.Length));
                bW.Write(serialBytes);
                bW.Write(ToUnixSeconds(producedOnUTC));

                bW.Flush();
                mS.Position = 0;

                using (System.Security.Cryptography.HashAlgorithm hash = HashAlgorithms.Create(hashAlgorithm))
                    return hash.ComputeHash(mS);
            }
        }

        #endregion

        #region public

        /// <summary>Checks that the assertion names this certificate and carries a valid signature from its issuer.</summary>
        public bool IsValid(Certificate certToCheck)
        {
            ArgumentNullException.ThrowIfNull(certToCheck);

            if (certToCheck.SerialNumber != _serialNumber)
                throw new CryptoException("Certificate serial number does not match with the not-revoked response.");

            Certificate signingCert = RevocationCertificate.GetSigningCertificate(certToCheck);

            HashAlgorithms.EnsureAllowedForVerification(_hashAlgo);
            AsymmetricCryptoKey.EnsurePublicKeyStrength(signingCert.PublicKeyEncryptionAlgorithm, signingCert.PublicKeyXML);

            return AsymmetricCryptoKey.Verify(GetHash(_formatVersion, _hashAlgo, _serialNumber, _producedOnUTC), _signature, _hashAlgo, signingCert);
        }

        /// <summary>True when the assertion was produced no more than <paramref name="maxAge"/> ago and not in the future.</summary>
        public bool IsFresh(DateTime nowUTC, TimeSpan maxAge)
        {
            if (maxAge <= TimeSpan.Zero)
                return false;

            if (_producedOnUTC > nowUTC + MaxClockSkew)
                return false;

            return nowUTC - _producedOnUTC <= maxAge;
        }

        public void WriteTo(Stream s)
        {
            s.Write(Encoding.ASCII.GetBytes("RG"), 0, 2);
            s.WriteByte(_formatVersion);

            byte[] serialBytes = Encoding.UTF8.GetBytes(_serialNumber);
            s.WriteByte(Convert.ToByte(serialBytes.Length));
            s.Write(serialBytes, 0, serialBytes.Length);

            s.Write(BitConverter.GetBytes(ToUnixSeconds(_producedOnUTC)), 0, 8);

            s.Write(BitConverter.GetBytes(Convert.ToUInt16(_signature.Length)), 0, 2);
            s.Write(_signature, 0, _signature.Length);

            s.WriteByte(Convert.ToByte(_hashAlgo.Length));
            s.Write(Encoding.ASCII.GetBytes(_hashAlgo), 0, _hashAlgo.Length);
        }

        /// <summary>Writes the full server response: status byte followed by the signed assertion.</summary>
        public void WriteServerResponseTo(Stream s)
        {
            s.WriteByte(ResponseStatus);
            WriteTo(s);
        }

        #endregion

        #region properties

        public string SerialNumber
        { get { return _serialNumber; } }

        public DateTime ProducedOnUTC
        { get { return _producedOnUTC; } }

        public byte[] Signature
        { get { return _signature; } }

        public string HashAlgorithm
        { get { return _hashAlgo; } }

        #endregion
    }
}
