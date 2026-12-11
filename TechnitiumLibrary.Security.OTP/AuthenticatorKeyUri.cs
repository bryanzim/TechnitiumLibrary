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

using QRCoder;
using System;
using System.Security.Cryptography;
using System.Web;

namespace TechnitiumLibrary.Security.OTP
{
    //https://github.com/google/google-authenticator/wiki/Key-Uri-Format

    public class AuthenticatorKeyUri
    {
        #region variables

        readonly string _type;
        readonly string _issuer;
        readonly string _accountName;
        readonly string _secret;
        readonly string _algorithm = "SHA1";
        readonly int _digits = 6;
        readonly int _period = 30;

        #endregion

        #region constructor

        public AuthenticatorKeyUri(string type, string issuer, string accountName, string secret, string algorithm = "SHA1", int digits = 6, int period = 30)
        {
            ArgumentNullException.ThrowIfNull(type, nameof(type));
            ArgumentNullException.ThrowIfNull(issuer, nameof(issuer));
            ArgumentNullException.ThrowIfNull(accountName, nameof(accountName));
            ArgumentNullException.ThrowIfNull(secret, nameof(secret));

            if (algorithm is null)
                algorithm = "SHA1";

            EnsureSupportedAlgorithm(algorithm);

            if ((digits < 6) || (digits > 8))
                throw new ArgumentOutOfRangeException(nameof(digits), "The digits value must be in 6-8 range.");

            if ((period < 1) || (period > 86400))
                throw new ArgumentOutOfRangeException(nameof(period), "The period value must be in 1-86400 range.");

            EnsureSecretStrength(secret);

            _type = type;
            _issuer = issuer;
            _accountName = accountName;
            _secret = secret;
            _algorithm = algorithm;
            _digits = digits;
            _period = period;
        }

        #endregion

        #region static

        // RFC 4226 recommends at least 128 bits of secret key material.
        public const int MinSecretBytes = 16;
        public const int DefaultSecretBytes = 20;

        public static AuthenticatorKeyUri Generate(string issuer, string accountName, int keySize = DefaultSecretBytes, string algorithm = "SHA1", int digits = 6, int period = 30)
        {
            if ((keySize < MinSecretBytes) || (keySize > 64))
                throw new ArgumentOutOfRangeException(nameof(keySize), "The key size must be between " + MinSecretBytes + " and 64 bytes.");

            Span<byte> key = stackalloc byte[keySize];
            RandomNumberGenerator.Fill(key);

            try
            {
                string secret = Base32.ToBase32String(key, true);
                return new AuthenticatorKeyUri("totp", issuer, accountName, secret, algorithm, digits, period);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        internal static void EnsureSupportedAlgorithm(string algorithm)
        {
            switch (algorithm.ToUpperInvariant())
            {
                case "SHA1":
                case "SHA256":
                case "SHA512":
                    return;

                default:
                    throw new NotSupportedException("OTP algorithm is not supported: " + algorithm);
            }
        }

        internal static void EnsureSecretStrength(string secret)
        {
            if (string.IsNullOrWhiteSpace(secret))
                throw new ArgumentException("The authenticator secret must not be empty.", nameof(secret));

            byte[] key = Base32.FromBase32String(secret);
            try
            {
                if ((key is null) || (key.Length < MinSecretBytes))
                    throw new ArgumentException("The authenticator secret must decode to at least " + MinSecretBytes + " bytes.", nameof(secret));
            }
            finally
            {
                if (key is not null)
                    CryptographicOperations.ZeroMemory(key);
            }
        }

        public static AuthenticatorKeyUri Parse(string keyUri)
        {
            return Parse(new Uri(keyUri));
        }

        public static AuthenticatorKeyUri Parse(Uri keyUri)
        {
            if (!keyUri.Scheme.Equals("otpauth", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"Failed to generate OTP: the key URI scheme '{keyUri.Scheme}' is not supported.");

            string type = HttpUtility.UrlDecode(keyUri.Host.ToLowerInvariant());
            string? issuer = null;
            string accountName;
            string? secret = null;
            string algorithm = "SHA1";
            int digits = 6;
            int period = 30;

            // Split the label on the first literal ':' before decoding so an issuer that
            // contains an encoded colon (%3A) is not mis-split into account name pieces.
            string escapedPath = keyUri.GetComponents(UriComponents.Path, UriFormat.UriEscaped);
            if (escapedPath.StartsWith('/'))
                escapedPath = escapedPath.Substring(1);

            if ((escapedPath.Length == 0) || escapedPath.Contains('/'))
                throw new ArgumentException("Failed to generate OTP: the key URI format is invalid.");

            int separator = escapedPath.IndexOf(':');
            if (separator < 0)
            {
                accountName = HttpUtility.UrlDecode(escapedPath);
            }
            else
            {
                issuer = HttpUtility.UrlDecode(escapedPath.Substring(0, separator));
                accountName = HttpUtility.UrlDecode(escapedPath.Substring(separator + 1));
            }

            string[] queryParts = keyUri.Query.TrimStart('?').Split('&');

            foreach (string queryPart in queryParts)
            {
                if (queryPart.Length == 0)
                    continue;

                string[] keyValue = queryPart.Split('=', 2);
                if (keyValue.Length != 2)
                    throw new ArgumentException("Failed to generate OTP: the key URI query parameter is invalid.");

                switch (keyValue[0].ToLowerInvariant())
                {
                    case "secret":
                        secret = HttpUtility.UrlDecode(keyValue[1]);
                        break;

                    case "issuer":
                        issuer = HttpUtility.UrlDecode(keyValue[1]);
                        break;

                    case "algorithm":
                        algorithm = HttpUtility.UrlDecode(keyValue[1]);
                        break;

                    case "digits":
                        if (!int.TryParse(keyValue[1], out digits))
                            throw new ArgumentException("Failed to generate OTP: the key URI 'digits' parameter failed to parse.");

                        break;

                    case "period":
                        if (!int.TryParse(keyValue[1], out period))
                            throw new ArgumentException("Failed to generate OTP: the key URI 'period' parameter failed to parse.");

                        break;
                }
            }

            ArgumentNullException.ThrowIfNull(issuer, nameof(issuer));
            ArgumentNullException.ThrowIfNull(secret, nameof(secret));

            return new AuthenticatorKeyUri(type, issuer, accountName, secret, algorithm, digits, period);
        }

        #endregion

        #region public

        public byte[] GetQRCodePngImage(int pixelsPerModule = 5)
        {
            using (QRCodeGenerator qrGenerator = new QRCodeGenerator())
            {
                using (QRCodeData qrCodeData = qrGenerator.CreateQrCode(ToString(), QRCodeGenerator.ECCLevel.Q))
                {
                    using (PngByteQRCode qrCode = new PngByteQRCode(qrCodeData))
                    {
                        return qrCode.GetGraphic(pixelsPerModule);
                    }
                }
            }
        }

        public override string ToString()
        {
            return "otpauth://" + Encode(_type) + "/" + Encode(_issuer) + ":" + Encode(_accountName) + "?" +
                "secret=" + Encode(_secret) +
                "&issuer=" + Encode(_issuer) +
                "&algorithm=" + Encode(_algorithm) +
                "&digits=" + _digits +
                "&period=" + _period;
        }

        static string Encode(string value)
        {
            return Uri.EscapeDataString(value);
        }

        #endregion

        #region properties

        public string Type
        { get { return _type; } }

        public string Issuer
        { get { return _issuer; } }

        public string AccountName
        { get { return _accountName; } }

        public string Secret
        { get { return _secret; } }

        public string Algorithm
        { get { return _algorithm; } }

        public int Digits
        { get { return _digits; } }

        public int Period
        { get { return _period; } }

        #endregion
    }
}
