/*
Technitium Library
Copyright (C) 2020  Shreyas Zare (shreyas@technitium.com)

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
using System.Net.Mail;
using System.Text;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Security.Cryptography
{
    public enum CertificateProfileFlags : uint
    {
        None = 0x0,
        Name = 0x1,
        Type = 0x2,
        EmailAddress = 0x4,
        Website = 0x8,
        PhoneNumber = 0x10,
        StreetAddress = 0x20,
        City = 0x40,
        State = 0x80,
        Country = 0x100,
        PostalCode = 0x200,
        All = uint.MaxValue
    }

    public enum CertificateProfileType : byte
    {
        Unknown = 0,
        Individual = 1,
        Organization = 2
    }

    public sealed class CertificateProfile
    {
        #region variables

        readonly byte _version;

        readonly CertificateProfileFlags _flags = CertificateProfileFlags.None;
        readonly CertificateProfileFlags _verified = CertificateProfileFlags.None;

        //optional fields below

        readonly string _name = null;
        readonly CertificateProfileType _type = CertificateProfileType.Unknown;

        readonly MailAddress _emailAddress = null;
        readonly Uri _website = null;
        readonly string _phoneNumber = null;

        readonly string _streetAddress = null;
        readonly string _city = null;
        readonly string _state = null;
        readonly string _country = null;
        readonly string _postalCode = null;

        #endregion

        #region constructor

        public CertificateProfile(string name = null, CertificateProfileType type = CertificateProfileType.Unknown, MailAddress emailAddress = null, Uri website = null, string phoneNumber = null, string streetAddress = null, string city = null, string state = null, string country = null, string postalCode = null, CertificateProfileFlags verificationFlags = CertificateProfileFlags.None)
        {
            _version = 1;
            _verified = verificationFlags;

            if (name != null)
            {
                _name = ValidateText(name, nameof(name));
                _flags |= CertificateProfileFlags.Name;
            }

            if (type != CertificateProfileType.Unknown)
            {
                _type = type;
                _flags |= CertificateProfileFlags.Type;
            }

            if (emailAddress != null)
            {
                ValidateText(emailAddress.Address, nameof(emailAddress));
                _emailAddress = emailAddress;
                _flags |= CertificateProfileFlags.EmailAddress;
            }

            if (website != null)
            {
                _website = ValidateWebsite(website, nameof(website));
                _flags |= CertificateProfileFlags.Website;
            }

            if (phoneNumber != null)
            {
                _phoneNumber = ValidateText(phoneNumber, nameof(phoneNumber));
                _flags |= CertificateProfileFlags.PhoneNumber;
            }

            if (streetAddress != null)
            {
                _streetAddress = ValidateText(streetAddress, nameof(streetAddress));
                _flags |= CertificateProfileFlags.StreetAddress;
            }

            if (city != null)
            {
                _city = ValidateText(city, nameof(city));
                _flags |= CertificateProfileFlags.City;
            }

            if (state != null)
            {
                _state = ValidateText(state, nameof(state));
                _flags |= CertificateProfileFlags.State;
            }

            if (country != null)
            {
                _country = ValidateText(country, nameof(country));
                _flags |= CertificateProfileFlags.Country;
            }

            if (postalCode != null)
            {
                _postalCode = ValidateText(postalCode, nameof(postalCode));
                _flags |= CertificateProfileFlags.PostalCode;
            }

            _verified = _verified & _flags;
        }

        public CertificateProfile(Stream s)
        {
            BinaryReader bR = new BinaryReader(s);

            if (Encoding.ASCII.GetString(bR.ReadExactBytes(2)) != "CP")
                throw new CryptoException("Invalid CertificateProfile format.");

            _version = bR.ReadByte();
            switch (_version)
            {
                case 1:
                    _flags = (CertificateProfileFlags)bR.ReadUInt32();
                    _verified = (CertificateProfileFlags)bR.ReadUInt32() & _flags; //a verified bit is meaningless without its field

                    if ((_flags & CertificateProfileFlags.Name) > 0)
                        _name = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.Type) > 0)
                        _type = (CertificateProfileType)bR.ReadByte();

                    if ((_flags & CertificateProfileFlags.EmailAddress) > 0)
                        _emailAddress = ReadEmailAddress(bR);

                    if ((_flags & CertificateProfileFlags.Website) > 0)
                        _website = ReadWebsite(bR);

                    if ((_flags & CertificateProfileFlags.PhoneNumber) > 0)
                        _phoneNumber = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.StreetAddress) > 0)
                        _streetAddress = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.City) > 0)
                        _city = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.State) > 0)
                        _state = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.Country) > 0)
                        _country = ReadText(bR);

                    if ((_flags & CertificateProfileFlags.PostalCode) > 0)
                        _postalCode = ReadText(bR);

                    break;

                default:
                    throw new CryptoException("CertificateProfile format version not supported.");
            }
        }

        #endregion

        #region private

        static bool ContainsControlCharacter(string value)
        {
            foreach (char c in value)
            {
                //CR/LF and other control characters (and Unicode line/paragraph separators) can forge extra lines when a field is rendered by ToString()
                if (char.IsControl(c) || (c == '\u2028') || (c == '\u2029'))
                    return true;
            }

            return false;
        }

        static string ValidateText(string value, string paramName)
        {
            if (ContainsControlCharacter(value))
                throw new ArgumentException("Certificate profile fields cannot contain control characters.", paramName);

            return value;
        }

        static Uri ValidateWebsite(Uri website, string paramName)
        {
            if (!website.IsAbsoluteUri || ((website.Scheme != Uri.UriSchemeHttp) && (website.Scheme != Uri.UriSchemeHttps)))
                throw new ArgumentException("Certificate profile website must be an absolute http or https URL.", paramName);

            ValidateText(website.AbsoluteUri, paramName);
            return website;
        }

        static string ReadText(BinaryReader bR)
        {
            string value = Encoding.UTF8.GetString(bR.ReadExactBytes(bR.ReadByte()));

            if (ContainsControlCharacter(value))
                throw new CryptoException("Invalid CertificateProfile format: field contains control characters.");

            return value;
        }

        static MailAddress ReadEmailAddress(BinaryReader bR)
        {
            string value = ReadText(bR);

            try
            {
                return new MailAddress(value);
            }
            catch (Exception ex) when ((ex is FormatException) || (ex is ArgumentException))
            {
                throw new InvalidCertificateException("Invalid CertificateProfile format: email address is not valid.", ex);
            }
        }

        static Uri ReadWebsite(BinaryReader bR)
        {
            string value = ReadText(bR);

            try
            {
                if (!Uri.TryCreate(value, UriKind.Absolute, out Uri website) || ((website.Scheme != Uri.UriSchemeHttp) && (website.Scheme != Uri.UriSchemeHttps)))
                    throw new CryptoException("Invalid CertificateProfile format: website must be an absolute http or https URL.");

                return website;
            }
            catch (UriFormatException ex)
            {
                throw new InvalidCertificateException("Invalid CertificateProfile format: website is not a valid URL.", ex);
            }
        }

        #endregion

        #region public

        public bool FieldExists(CertificateProfileFlags field)
        {
            return (_flags & field) > 0;
        }

        public bool IsFieldVerified(CertificateProfileFlags field)
        {
            return (_verified & field) > 0;
        }

        public override string ToString()
        {
            StringBuilder output = new StringBuilder();

            if ((_flags & CertificateProfileFlags.Name) > 0)
            {
                if ((_verified & CertificateProfileFlags.Name) > 0)
                    output.AppendLine("Name (verified): " + _name);
                else
                    output.AppendLine("Name: " + _name);
            }

            if ((_flags & CertificateProfileFlags.EmailAddress) > 0)
            {
                if ((_verified & CertificateProfileFlags.EmailAddress) > 0)
                    output.AppendLine("Email Address (verified): " + _emailAddress.Address);
                else
                    output.AppendLine("Email Address: " + _emailAddress.Address);
            }

            if ((_flags & CertificateProfileFlags.Website) > 0)
            {
                if ((_verified & CertificateProfileFlags.Website) > 0)
                    output.AppendLine("Website (verified): " + _website.AbsoluteUri);
                else
                    output.AppendLine("Website: " + _website.AbsoluteUri);
            }

            if ((_flags & CertificateProfileFlags.PhoneNumber) > 0)
            {
                if ((_verified & CertificateProfileFlags.PhoneNumber) > 0)
                    output.AppendLine("Phone Number (verified): " + _phoneNumber);
                else
                    output.AppendLine("Phone Number: " + _phoneNumber);
            }

            if ((_flags & CertificateProfileFlags.StreetAddress) > 0)
            {
                if ((_verified & CertificateProfileFlags.StreetAddress) > 0)
                    output.AppendLine("Street Address (verified): " + _streetAddress);
                else
                    output.AppendLine("Street Address: " + _streetAddress);
            }

            if ((_flags & CertificateProfileFlags.City) > 0)
            {
                if ((_verified & CertificateProfileFlags.City) > 0)
                    output.AppendLine("City (verified): " + _city);
                else
                    output.AppendLine("City: " + _city);
            }

            if ((_flags & CertificateProfileFlags.State) > 0)
            {
                if ((_verified & CertificateProfileFlags.State) > 0)
                    output.AppendLine("State (verified): " + _state);
                else
                    output.AppendLine("State: " + _state);
            }

            if ((_flags & CertificateProfileFlags.Country) > 0)
            {
                if ((_verified & CertificateProfileFlags.Country) > 0)
                    output.AppendLine("Country (verified): " + _country);
                else
                    output.AppendLine("Country: " + _country);
            }

            if ((_flags & CertificateProfileFlags.PostalCode) > 0)
            {
                if ((_verified & CertificateProfileFlags.PostalCode) > 0)
                    output.AppendLine("PostalCode (verified): " + _postalCode);
                else
                    output.AppendLine("PostalCode: " + _postalCode);
            }

            return output.ToString();
        }

        public override bool Equals(object obj)
        {
            if (obj is null)
                return false;

            if (ReferenceEquals(this, obj))
                return true;

            CertificateProfile cP = obj as CertificateProfile;

            if (cP == null)
                return false;

            if (cP._version != _version)
                return false;

            if (cP._verified != _verified)
                return false;

            if (cP._name != _name)
                return false;

            if (cP._type != _type)
                return false;

            if (cP._emailAddress?.Address != _emailAddress?.Address)
                return false;

            if (cP._website?.AbsoluteUri != _website?.AbsoluteUri)
                return false;

            if (cP._phoneNumber != _phoneNumber)
                return false;

            if (cP._streetAddress != _streetAddress)
                return false;

            if (cP._city != _city)
                return false;

            if (cP._state != _state)
                return false;

            if (cP._country != _country)
                return false;

            if (cP._postalCode != _postalCode)
                return false;

            return true;
        }

        public override int GetHashCode()
        {
            HashCode hash = new HashCode();
            hash.Add(_version);
            hash.Add(_verified);
            hash.Add(_name);
            hash.Add(_type);
            hash.Add(_emailAddress?.Address);
            hash.Add(_website?.AbsoluteUri);
            hash.Add(_phoneNumber);
            hash.Add(_streetAddress);
            hash.Add(_city);
            hash.Add(_state);
            hash.Add(_country);
            hash.Add(_postalCode);
            return hash.ToHashCode();
        }

        public void WriteTo(Stream s)
        {
            byte[] buffer;

            BinaryWriter bW = new BinaryWriter(s);

            bW.Write(Encoding.ASCII.GetBytes("CP"));
            bW.Write(_version);

            bW.Write((uint)_flags);
            bW.Write((uint)_verified);

            if ((_flags & CertificateProfileFlags.Name) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_name);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.Type) > 0)
                bW.Write((byte)_type);

            if ((_flags & CertificateProfileFlags.EmailAddress) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_emailAddress.Address);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.Website) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_website.AbsoluteUri);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.PhoneNumber) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_phoneNumber);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.StreetAddress) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_streetAddress);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.City) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_city);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.State) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_state);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.Country) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_country);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }

            if ((_flags & CertificateProfileFlags.PostalCode) > 0)
            {
                buffer = Encoding.UTF8.GetBytes(_postalCode);
                bW.Write(Convert.ToByte(buffer.Length));
                bW.Write(buffer);
            }
        }

        #endregion

        #region properties

        public byte Version
        { get { return _version; } }

        public CertificateProfileFlags Verified
        { get { return _verified; } }

        public CertificateProfileFlags Flags
        { get { return _flags; } }

        public string Name
        { get { return _name; } }

        public CertificateProfileType Type
        { get { return _type; } }

        public MailAddress EmailAddress
        { get { return _emailAddress; } }

        public Uri Website
        { get { return _website; } }

        public string PhoneNumber
        { get { return _phoneNumber; } }

        public string StreetAddress
        { get { return _streetAddress; } }

        public string City
        { get { return _city; } }

        public string State
        { get { return _state; } }

        public string Country
        { get { return _country; } }

        public string PostalCode
        { get { return _postalCode; } }

        #endregion
    }
}