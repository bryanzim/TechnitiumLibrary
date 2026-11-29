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
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Net.Dns.ResourceRecords
{
    public enum DnssecNSEC3HashAlgorithm : byte
    {
        Unknown = 0,
        SHA1 = 1
    }

    [Flags]
    public enum DnssecNSEC3Flags : byte
    {
        None = 0,
        OptOut = 1
    }

    //DNS Security (DNSSEC) Hashed Authenticated Denial of Existence
    //https://datatracker.ietf.org/doc/html/rfc5155

    //Authenticated Denial of Existence in the DNS 
    //https://datatracker.ietf.org/doc/html/rfc7129

    public class DnsNSEC3RecordData : DnsResourceRecordData
    {
        #region variables

        DnssecNSEC3HashAlgorithm _hashAlgorithm;
        DnssecNSEC3Flags _flags;
        ushort _iterations;
        byte[] _salt = null!;
        byte[] _nextHashedOwnerNameValue = null!;
        IReadOnlyList<DnsResourceRecordType> _types = null!;

        string _nextHashedOwnerName = null!;
        bool _isInsecureDelegation;
        bool _isAncestorDelegation;

        byte[] _rData = null!;

        #endregion

        #region constructors

        public DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm hashAlgorithm, DnssecNSEC3Flags flags, ushort iterations, byte[] salt, byte[] nextHashedOwnerName, IReadOnlyList<DnsResourceRecordType> types)
        {
            if (salt is null)
                throw new ArgumentNullException(nameof(salt));

            if (salt.Length > 255)
                throw new ArgumentException("NSEC3 salt length cannot exceed 255 octets.", nameof(salt));

            if (nextHashedOwnerName is null)
                throw new ArgumentNullException(nameof(nextHashedOwnerName));

            if ((nextHashedOwnerName.Length < 1) || (nextHashedOwnerName.Length > 255))
                throw new ArgumentException("NSEC3 next hashed owner name length must be between 1 and 255 octets.", nameof(nextHashedOwnerName));

            _hashAlgorithm = hashAlgorithm;
            _flags = flags;
            _iterations = iterations;
            _salt = salt;
            _nextHashedOwnerNameValue = nextHashedOwnerName;
            _types = types;

            Serialize();
        }

        public DnsNSEC3RecordData(Stream s)
            : base(s)
        { }

        #endregion

        #region static

        public static string GetNextCloserName(string domain, string closestEncloser)
        {
            if (domain.Length <= closestEncloser.Length)
                throw new InvalidOperationException();

            string[] labels = domain.Split('.');
            string? nextCloserName = null;

            for (int i = 0; i < labels.Length; i++)
            {
                if (nextCloserName is null)
                    nextCloserName = labels[labels.Length - 1 - i];
                else
                    nextCloserName = labels[labels.Length - 1 - i] + "." + nextCloserName;

                if (nextCloserName.Length > closestEncloser.Length)
                    break;
            }

            return nextCloserName!;
        }

        public static byte[] GetHashedOwnerNameFrom(string domain)
        {
            return Base32.FromBase32HexString(GetHashedOwnerNameBase32HexStringFrom(domain));
        }

        #endregion

        #region private

        internal static async Task<DnssecProofOfNonExistence> GetValidatedProofOfNonExistenceAsync(IReadOnlyList<DnsResourceRecord> nsec3Records, string domain, DnsResourceRecordType type, bool wildcardAnswerValidation, string? wildcardNextCloserName, string? wildcardZoneName, DnsClient.ResolverContext? context = null)
        {
            //find proof for closest encloser
            string? closestEncloser;
            string? nextCloserName;
            string? closestEncloserZoneName;
            bool foundClosestEncloserProof;
            byte[] closestEncloserSalt = null;
            ushort closestEncloserIterations = 0;
            DnssecNSEC3HashAlgorithm closestEncloserHashAlgorithm = DnssecNSEC3HashAlgorithm.Unknown;
            bool unsupportedIterations = false;
            bool sawSupportedNsec3 = false;

            DnssecProofOfNonExistence NoProof()
            {
                if (unsupportedIterations && !sawSupportedNsec3)
                    return DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue;

                return DnssecProofOfNonExistence.NoProof;
            }

            async Task<string> HashNsec3NameAsync(DnsNSEC3RecordData nsec3, string name)
            {
                if (context is not null)
                {
                    if (context.MaxNsec3Hashes < 1)
                    {
                        if (context.MaxNsec3Suspensions <= 1)
                            return null;

                        context.DecrementMaxNsec3Suspensions();

                        //suspend current task by yielding
                        await Task.Yield();

                        context.ResetMaxNsec3Hashes();
                    }

                    context.DecrementMaxNsec3Hashes();
                }

                return nsec3.ComputeHashedOwnerName(name);
            }

            bool TryUseSupportedNsec3(DnsNSEC3RecordData nsec3)
            {
                if (nsec3.HashAlgorithm != DnssecNSEC3HashAlgorithm.SHA1)
                    return false;

                if (nsec3.Iterations > DnsClient.MAX_NSEC3_ITERATIONS)
                {
                    unsupportedIterations = true;
                    return false;
                }

                sawSupportedNsec3 = true;
                return true;
            }

            if (wildcardAnswerValidation)
            {
                //wildcard answer case
                if ((wildcardNextCloserName is null) || (wildcardZoneName is null))
                    throw new InvalidOperationException();

                //rfc5155#section-7.2.6 - It is not necessary to return an NSEC3 RR that matches the closest encloser, as the existence of this closest encloser is proven by the presence of the expanded wildcard in the response.
                closestEncloser = GetParentZone(wildcardNextCloserName);
                if (closestEncloser is null)
                    return DnssecProofOfNonExistence.NoProof; //could not find any proof

                nextCloserName = wildcardNextCloserName;
                closestEncloserZoneName = wildcardZoneName;
                foundClosestEncloserProof = true;
            }
            else
            {
                closestEncloser = domain;
                nextCloserName = null;
                closestEncloserZoneName = null;
                foundClosestEncloserProof = false;
            }

            while (!foundClosestEncloserProof)
            {
                foreach (DnsResourceRecord nsec3Record in nsec3Records)
                {
                    if (nsec3Record.Type != DnsResourceRecordType.NSEC3)
                        continue;

                    DnsNSEC3RecordData nsec3 = nsec3Record.RDATA as DnsNSEC3RecordData;
                    if (!TryUseSupportedNsec3(nsec3))
                        continue;

                    if (!DnsNSECRecordData.IsAuthenticatedDenialRecord(nsec3Record))
                        continue;

                    string nsec3ZoneName = GetHashedOwnerNameZoneNameFrom(nsec3Record.Name);
                    if (!NameIsInZone(domain, nsec3ZoneName))
                        continue;

                    string hashedClosestEncloser = await HashNsec3NameAsync(nsec3, closestEncloser);
                    if (hashedClosestEncloser is null)
                        return DnssecProofOfNonExistence.TooManyNsec3HashOperations;

                    string hashedClosestEncloserDomain = hashedClosestEncloser + (nsec3ZoneName.Length > 0 ? "." + nsec3ZoneName : "");

                    if (DnsDatagram.EqualsIgnoreCaseAscii(nsec3Record.Name, hashedClosestEncloserDomain))
                    {
                        //found proof for closest encloser

                        if (DnsDatagram.EqualsIgnoreCaseAscii(closestEncloser, domain))
                        {
                            //domain matches exactly with closest encloser

                            //check if the NSEC3 is an "ancestor delegation"
                            if ((type != DnsResourceRecordType.DS) && nsec3._isAncestorDelegation)
                                continue; //cannot prove with ancestor delegation NSEC3; try next NSEC3

                            return nsec3.GetProofOfNonExistenceFromRecordTypes(type);
                        }

                        // A zone-cut NSEC3 is not a closest encloser for names in the child zone.
                        // Walk further up instead of stopping on this span.
                        if (AncestorDelegationCannotProveName(nsec3, nsec3Record.Name, nsec3ZoneName, domain, closestEncloser, type))
                            continue;

                        closestEncloserZoneName = nsec3ZoneName;
                        closestEncloserSalt = nsec3.Salt;
                        closestEncloserIterations = nsec3.Iterations;
                        closestEncloserHashAlgorithm = nsec3.HashAlgorithm;
                        foundClosestEncloserProof = true;
                        break;
                    }
                }

                if (foundClosestEncloserProof)
                    break;

                nextCloserName = closestEncloser;
                closestEncloser = GetParentZone(closestEncloser);
                if (closestEncloser is null)
                    return NoProof(); //could not find any proof
            }

            //find proof for next closer name
            bool foundNextCloserNameProof = false;

            foreach (DnsResourceRecord nsec3Record in nsec3Records)
            {
                if (nsec3Record.Type != DnsResourceRecordType.NSEC3)
                    continue;

                DnsNSEC3RecordData nsec3 = nsec3Record.RDATA as DnsNSEC3RecordData;
                if (!TryUseSupportedNsec3(nsec3))
                    continue;

                if (!DnsNSECRecordData.IsAuthenticatedDenialRecord(nsec3Record))
                    continue;

                string nsec3ZoneName = GetHashedOwnerNameZoneNameFrom(nsec3Record.Name);
                if (!NameIsInZone(domain, nsec3ZoneName))
                    continue;

                if ((closestEncloserZoneName is not null) && !DnsDatagram.EqualsIgnoreCaseAscii(nsec3ZoneName, closestEncloserZoneName))
                    continue;

                if (closestEncloserSalt is not null)
                {
                    if (nsec3.HashAlgorithm != closestEncloserHashAlgorithm)
                        continue;

                    if (nsec3.Iterations != closestEncloserIterations)
                        continue;

                    if ((nsec3.Salt is null) || !nsec3.Salt.AsSpan().SequenceEqual(closestEncloserSalt))
                        continue;
                }

                string nextHashedOwnerName = nsec3._nextHashedOwnerName + (nsec3ZoneName.Length > 0 ? "." + nsec3ZoneName : "");
                string hashedNextCloserName = await HashNsec3NameAsync(nsec3, nextCloserName);
                if (hashedNextCloserName is null)
                    return DnssecProofOfNonExistence.TooManyNsec3HashOperations;

                hashedNextCloserName += nsec3ZoneName.Length > 0 ? "." + nsec3ZoneName : "";

                if (DnsNSECRecordData.IsDomainCovered(nsec3Record.Name, nextHashedOwnerName, hashedNextCloserName))
                {
                    //found proof of cover for hashed next closer name

                    if (AncestorDelegationCannotProveName(nsec3, nsec3Record.Name, nsec3ZoneName, nextCloserName, closestEncloser, type))
                        continue;

                    if (nsec3._flags.HasFlag(DnssecNSEC3Flags.OptOut))
                    {
                        //Opt-Out covers insecure delegations only. It does not prove a wildcard expansion's next closer name is absent.
                        if (wildcardAnswerValidation)
                            return NoProof();

                        return DnssecProofOfNonExistence.OptOut;
                    }

                    if (wildcardAnswerValidation)
                        return DnssecProofOfNonExistence.NxDomain; //since wildcard was already validated; the domain does not exists

                    foundNextCloserNameProof = true;
                    break;
                }
            }

            if (!foundNextCloserNameProof)
                return NoProof();

            //found next closer name proof; so the domain does not exists but there could be a possibility of wildcard that may exist which also needs to be proved as non-existent

            //find proof for wildcard NXDomain
            string wildcardDomain = closestEncloser!.Length > 0 ? "*." + closestEncloser : "*";
            string? hashedWildcardDomainName = null;

            foreach (DnsResourceRecord nsec3Record in nsec3Records)
            {
                if (nsec3Record.Type != DnsResourceRecordType.NSEC3)
                    continue;

                DnsNSEC3RecordData nsec3 = nsec3Record.RDATA as DnsNSEC3RecordData;
                if (!TryUseSupportedNsec3(nsec3))
                    continue;

                if (!DnsNSECRecordData.IsAuthenticatedDenialRecord(nsec3Record))
                    continue;

                string nsec3ZoneName = GetHashedOwnerNameZoneNameFrom(nsec3Record.Name);
                if (!NameIsInZone(domain, nsec3ZoneName))
                    continue;

                if ((closestEncloserZoneName is not null) && !DnsDatagram.EqualsIgnoreCaseAscii(nsec3ZoneName, closestEncloserZoneName))
                    continue;

                if (closestEncloserSalt is not null)
                {
                    if (nsec3.HashAlgorithm != closestEncloserHashAlgorithm)
                        continue;

                    if (nsec3.Iterations != closestEncloserIterations)
                        continue;

                    if ((nsec3.Salt is null) || !nsec3.Salt.AsSpan().SequenceEqual(closestEncloserSalt))
                        continue;
                }

                string nextHashedOwnerName = nsec3._nextHashedOwnerName + (nsec3ZoneName.Length > 0 ? "." + nsec3ZoneName : "");

                if (hashedWildcardDomainName is null)
                    hashedWildcardDomainName = nsec3.ComputeHashedOwnerName(wildcardDomain) + (closestEncloserZoneName!.Length > 0 ? "." + closestEncloserZoneName : "");

                if (DnsDatagram.EqualsIgnoreCaseAscii(nsec3Record.Name, hashedWildcardDomainName))
                {
                    //found proof for wildcard domain

                    //check if the NSEC3 is an "ancestor delegation"
                    if ((type != DnsResourceRecordType.DS) && nsec3._isAncestorDelegation)
                        continue; //cannot prove with ancestor delegation NSEC3; try next NSEC3

                    //wildcard domain exists; find if record set exists or no data
                    return nsec3.GetProofOfNonExistenceFromRecordTypes(type);
                }
                else if (DnsNSECRecordData.IsDomainCovered(nsec3Record.Name, nextHashedOwnerName, hashedWildcardDomainName))
                {
                    //found proof of cover for wildcard domain

                    if (AncestorDelegationCannotProveName(nsec3, nsec3Record.Name, nsec3ZoneName, wildcardDomain, closestEncloser, type))
                        continue;

                    if (nsec3._flags.HasFlag(DnssecNSEC3Flags.OptOut))
                    {
                        //there is opt-out so there could be a wildcard domain
                        //response failed to prove that the domain does not exists since a wildcard MAY exists
                        return NoProof();
                    }

                    //no opt-out so wildcard domain does not exists
                    //proved that the actual domain does not exists since a wildcard does not exists
                    return DnssecProofOfNonExistence.NxDomain;
                }
            }

            //found no proof
            return NoProof();
        }

        private static bool AncestorDelegationCannotProveName(DnsNSEC3RecordData nsec3, string nsec3OwnerName, string nsec3ZoneName, string provedName, string closestEncloser, DnsResourceRecordType type)
        {
            if (!nsec3._isAncestorDelegation || (provedName is null))
                return false;

            // DS at the delegation owner is proved by this parent NSEC3.
            if ((type == DnsResourceRecordType.DS) && (closestEncloser is not null) && DnsDatagram.EqualsIgnoreCaseAscii(provedName, closestEncloser))
                return false;

            // Hashed owner names rarely sit above the query, but a literal parent name must not prove the child.
            if (DnsDatagram.IsNameUnder(provedName, nsec3OwnerName))
                return true;

            // The span that starts at a zone-cut closest encloser covers child names only by hash order.
            if ((closestEncloser is null) || !DnsDatagram.IsNameUnder(provedName, closestEncloser))
                return false;

            string hashedClosestEncloser = nsec3.ComputeHashedOwnerName(closestEncloser);
            string hashedClosestEncloserDomain = hashedClosestEncloser + (nsec3ZoneName.Length > 0 ? "." + nsec3ZoneName : "");
            return DnsDatagram.EqualsIgnoreCaseAscii(nsec3OwnerName, hashedClosestEncloserDomain);
        }

        private DnssecProofOfNonExistence GetProofOfNonExistenceFromRecordTypes(DnsResourceRecordType checkType)
        {
            if ((checkType == DnsResourceRecordType.DS) && _isInsecureDelegation)
                return DnssecProofOfNonExistence.InsecureDelegation;

            // RFC 4035 §5.2 / RFC 6840 §4.4: an NSEC3 with the SOA bit is from the child and
            // must not prove DS absence at the cut.
            if ((checkType == DnsResourceRecordType.DS) && !_isAncestorDelegation && !_isInsecureDelegation)
            {
                foreach (DnsResourceRecordType type in _types)
                {
                    if (type == DnsResourceRecordType.SOA)
                        return DnssecProofOfNonExistence.NoProof;
                }
            }

            //find if record set exists
            foreach (DnsResourceRecordType type in _types)
            {
                if ((type == checkType) || (type == DnsResourceRecordType.CNAME))
                    return DnssecProofOfNonExistence.RecordSetExists;
            }

            //found no record set
            return DnssecProofOfNonExistence.NoData;
        }

        private static string GetHashedOwnerNameBase32HexStringFrom(string domain)
        {
            int i = domain.IndexOf('.');
            if (i < 0)
                return domain;

            return domain.Substring(0, i);
        }

        private static bool NameIsInZone(string name, string zone)
        {
            if (name is null)
                return false;

            if (string.IsNullOrEmpty(zone))
                return true;

            return DnsDatagram.EqualsIgnoreCaseAscii(name, zone) || DnsDatagram.IsNameUnder(name, zone);
        }

        private static string GetHashedOwnerNameZoneNameFrom(string domain)
        {
            int i = domain.IndexOf('.');
            if (i < 0)
                return "";

            return domain.Substring(i + 1);
        }

        private static string? GetParentZone(string domain)
        {
            if (domain.Length == 0)
                return null; //no parent for root

            int i = domain.IndexOf('.');
            if (i > -1)
                return domain.Substring(i + 1);

            //return root zone
            return string.Empty;
        }

        internal static byte[] ComputeHashedOwnerName(string ownerName, DnssecNSEC3HashAlgorithm hashAlgorithm, ushort iterations, byte[] salt)
        {
            switch (hashAlgorithm)
            {
                case DnssecNSEC3HashAlgorithm.SHA1:
                    byte[] x;

                    using (MemoryStream mS = new MemoryStream(Math.Max(ownerName.Length, SHA1.HashSizeInBytes)))
                    {
                        DnsDatagram.SerializeDomainName(DnsDatagram.ToLowerInvariantAscii(ownerName), mS);
                        mS.Write(salt);

                        mS.Position = 0;
                        x = SHA1.HashData(mS);

                        for (int i = 0; i < iterations; i++)
                        {
                            mS.SetLength(0);

                            mS.Write(x);
                            mS.Write(salt);

                            mS.Position = 0;
                            x = SHA1.HashData(mS);
                        }
                    }

                    return x;

                default:
                    throw new NotSupportedException("NSEC3 hash algorithm is not supported: " + hashAlgorithm.ToString());
            }
        }

        private void Serialize()
        {
            using (MemoryStream mS = new MemoryStream())
            {
                mS.WriteByte((byte)_hashAlgorithm);
                mS.WriteByte((byte)_flags);
                DnsDatagram.WriteUInt16NetworkOrder(_iterations, mS);
                mS.WriteByte((byte)_salt.Length);
                mS.Write(_salt);
                mS.WriteByte((byte)_nextHashedOwnerNameValue.Length);
                mS.Write(_nextHashedOwnerNameValue);
                DnsNSECRecordData.WriteTypeBitMapsTo(_types, mS);

                _rData = mS.ToArray();
            }

            _nextHashedOwnerName = Base32.ToBase32HexString(_nextHashedOwnerNameValue);

            CheckForDelegation();
        }

        private void CheckForDelegation()
        {
            bool foundDS = false;
            bool foundSOA = false;
            bool foundNS = false;

            foreach (DnsResourceRecordType type in _types)
            {
                switch (type)
                {
                    case DnsResourceRecordType.DS:
                        foundDS = true;
                        break;

                    case DnsResourceRecordType.SOA:
                        foundSOA = true;
                        break;

                    case DnsResourceRecordType.NS:
                        foundNS = true;
                        break;
                }
            }

            _isInsecureDelegation = !foundDS && !foundSOA && foundNS;
            _isAncestorDelegation = foundNS && !foundSOA;
        }

        #endregion

        #region protected

        protected override void ReadRecordData(Stream s)
        {
            // hash(1) + flags(1) + iterations(2) + salt length(1) + hash length(1) + at least 1 next-hash octet
            if (_rdLength < 7)
                throw new InvalidDataException("NSEC3 RDATA must be at least 7 bytes.");

            _rData = s.ReadExactly(_rdLength);

            using (MemoryStream mS = new MemoryStream(_rData))
            {
                _hashAlgorithm = (DnssecNSEC3HashAlgorithm)mS.ReadByteValue();
                _flags = (DnssecNSEC3Flags)mS.ReadByteValue();
                _iterations = DnsDatagram.ReadUInt16NetworkOrder(mS);
                _salt = mS.ReadExactly(mS.ReadByteValue());
                _nextHashedOwnerNameValue = mS.ReadExactly(mS.ReadByteValue());
                if (_nextHashedOwnerNameValue.Length < 1)
                    throw new InvalidDataException("NSEC3 next hashed owner name length must be at least 1 octet.");

                _types = DnsNSECRecordData.ReadTypeBitMapsFrom(mS, (int)(mS.Length - mS.Position));
            }

            _nextHashedOwnerName = Base32.ToBase32HexString(_nextHashedOwnerNameValue);

            CheckForDelegation();
        }

        protected override void WriteRecordData(Stream s, List<DnsDomainOffset>? domainEntries, bool canonicalForm)
        {
            s.Write(_rData);
        }

        #endregion

        #region internal

        internal static async Task<DnsNSEC3RecordData> FromZoneFileEntryAsync(ZoneFile zoneFile)
        {
            Stream? rdata = await zoneFile.GetRData();
            if (rdata is not null)
                return new DnsNSEC3RecordData(rdata);

            DnssecNSEC3HashAlgorithm hashAlgorithm = (DnssecNSEC3HashAlgorithm)byte.Parse(await zoneFile.PopFieldAsync());
            DnssecNSEC3Flags flags = (DnssecNSEC3Flags)byte.Parse(await zoneFile.PopFieldAsync());
            ushort iterations = ushort.Parse(await zoneFile.PopFieldAsync());
            byte[] salt;
            {
                string value = await zoneFile.PopFieldAsync();
                if (value == "-")
                    salt = Array.Empty<byte>();
                else
                    salt = Convert.FromHexString(value);
            }

            byte[] nextHashedOwnerName = Base32.FromBase32HexString(await zoneFile.PopFieldAsync());

            List<DnsResourceRecordType> types = new List<DnsResourceRecordType>();

            do
            {
                string? type = await zoneFile.PopItemAsync();
                if (type is null)
                    break;

                types.Add(Enum.Parse<DnsResourceRecordType>(type, true));
            }
            while (true);

            return new DnsNSEC3RecordData(hashAlgorithm, flags, iterations, salt, nextHashedOwnerName, types);
        }

        internal override string ToZoneFileEntry(string? originDomain = null)
        {
            string str = (byte)_hashAlgorithm + " " + (byte)_flags + " " + _iterations + " " + (_salt.Length == 0 ? "-" : Convert.ToHexString(_salt)) + " " + Base32.ToBase32HexString(_nextHashedOwnerNameValue);

            foreach (DnsResourceRecordType type in _types)
                str += " " + type.ToString();

            return str;
        }

        #endregion

        #region public

        public string ComputeHashedOwnerName(string ownerName)
        {
            return Base32.ToBase32HexString(ComputeHashedOwnerName(ownerName, _hashAlgorithm, _iterations, _salt));
        }

        public override bool Equals(object? obj)
        {
            if (obj is null)
                return false;

            if (ReferenceEquals(this, obj))
                return true;

            if (obj is DnsNSEC3RecordData other)
            {
                if (_hashAlgorithm != other._hashAlgorithm)
                    return false;

                if (_flags != other._flags)
                    return false;

                if (_iterations != other._iterations)
                    return false;

                if (!_salt.SequenceEqual(other._salt))
                    return false;

                if (!_nextHashedOwnerNameValue.SequenceEqual(other._nextHashedOwnerNameValue))
                    return false;

                if (_types.Count != other._types.Count)
                    return false;

                for (int i = 0; i < _types.Count; i++)
                {
                    if (_types[i] != other._types[i])
                        return false;
                }

                return true;
            }

            return false;
        }

        public override int GetHashCode()
        {
            HashCode hash = new HashCode();
            hash.Add(_hashAlgorithm);
            hash.Add(_flags);
            hash.Add(_iterations);
            hash.Add(_salt.GetArrayHashCode());
            hash.Add(_nextHashedOwnerNameValue.GetArrayHashCode());

            foreach (DnsResourceRecordType type in _types)
                hash.Add(type);

            return hash.ToHashCode();
        }

        public override void SerializeTo(Utf8JsonWriter jsonWriter)
        {
            jsonWriter.WriteStartObject();

            jsonWriter.WriteString("HashAlgorithm", _hashAlgorithm.ToString());
            jsonWriter.WriteString("Flags", _flags.ToString());
            jsonWriter.WriteNumber("Iterations", _iterations);
            jsonWriter.WriteString("Salt", Convert.ToHexString(_salt));
            jsonWriter.WriteString("NextHashedOwnerName", _nextHashedOwnerName);

            jsonWriter.WritePropertyName("Types");
            jsonWriter.WriteStartArray();

            foreach (DnsResourceRecordType type in _types)
                jsonWriter.WriteStringValue(type.ToString());

            jsonWriter.WriteEndArray();

            jsonWriter.WriteEndObject();
        }

        #endregion

        #region properties

        public DnssecNSEC3HashAlgorithm HashAlgorithm
        { get { return _hashAlgorithm; } }

        public DnssecNSEC3Flags Flags
        { get { return _flags; } }

        public ushort Iterations
        { get { return _iterations; } }

        public byte[] Salt
        { get { return _salt; } }

        public string NextHashedOwnerName
        { get { return _nextHashedOwnerName; } }

        public byte[] NextHashedOwnerNameValue
        { get { return _nextHashedOwnerNameValue; } }

        public IReadOnlyList<DnsResourceRecordType> Types
        { get { return _types; } }

        public override int UncompressedLength
        { get { return _rData.Length; } }

        #endregion
    }
}
