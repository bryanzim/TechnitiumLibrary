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
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary.IO;

namespace TechnitiumLibrary.Net.Dns.ResourceRecords
{
    public enum DnssecProofOfNonExistence
    {
        NoProof = 0,
        NxDomain = 1,
        NoData = 2,
        RecordSetExists = 3,
        OptOut = 4,
        InsecureDelegation = 5,
        UnsupportedNSEC3IterationsValue = 6,
        TooManyNsec3HashOperations = 7
    }

    //Authenticated Denial of Existence in the DNS 
    //https://datatracker.ietf.org/doc/html/rfc7129

    //Clarifications and Implementation Notes for DNS Security (DNSSEC)
    //https://datatracker.ietf.org/doc/html/rfc6840

    public class DnsNSECRecordData : DnsResourceRecordData
    {
        #region variables

        string _nextDomainName = null!;
        IReadOnlyList<DnsResourceRecordType> _types = null!;

        bool _isInsecureDelegation;
        bool _isAncestorDelegation;

        byte[] _rData = null!;

        #endregion

        #region constructor

        public DnsNSECRecordData(string nextDomainName, IReadOnlyList<DnsResourceRecordType> types)
        {
            _nextDomainName = nextDomainName;
            _types = types;

            Serialize();
        }

        public DnsNSECRecordData(Stream s)
            : base(s)
        { }

        #endregion

        #region static

        public static string GetWildcardFor(DnsResourceRecord nsecRecord, string nxDomain)
        {
            DnsNSECRecordData nsec = (nsecRecord.RDATA as DnsNSECRecordData)!;

            string w1 = GetWildcardFor(nsecRecord.Name, nxDomain);
            string w2 = GetWildcardFor(nsec._nextDomainName, nxDomain);

            byte wc1 = DnsRRSIGRecordData.GetLabelCount(w1);
            byte wc2 = DnsRRSIGRecordData.GetLabelCount(w2);

            if (wc1 > wc2)
                return w1;

            return w2;
        }

        public static bool IsDomainCovered(string ownerName, string nextDomainName, string domain)
        {
            int x = CanonicalComparison(ownerName, domain);
            int y = CanonicalComparison(nextDomainName, domain);
            int z = CanonicalComparison(ownerName, nextDomainName);

            if (z < 0)
                return (x < 0) && (y > 0);
            else
                return ((x < 0) && (y < 0)) || ((x > 0) && (y > 0)); //last NSEC
        }

        public static int CanonicalComparison(string domain1, string domain2)
        {
            string[] labels1 = GetCanonicalLabels(domain1);
            string[] labels2 = GetCanonicalLabels(domain2);

            int minLength = labels1.Length;

            if (labels2.Length < minLength)
                minLength = labels2.Length;

            for (int i = 0; i < minLength; i++)
            {
                int value = CanonicalComparison(Encoding.Latin1.GetBytes(labels1[labels1.Length - 1 - i]), Encoding.Latin1.GetBytes(labels2[labels2.Length - 1 - i]));
                if (value != 0)
                    return value;
            }

            if (labels1.Length < labels2.Length)
                return -1;

            if (labels1.Length > labels2.Length)
                return 1;

            return 0;
        }

        static string[] GetCanonicalLabels(string domain)
        {
            if (string.IsNullOrEmpty(domain))
                return [];

            return DnsDatagram.ToLowerInvariantAscii(domain).Split('.');
        }

        public static int CanonicalComparison(byte[] x, byte[] y)
        {
            int minLength = x.Length;

            if (y.Length < minLength)
                minLength = y.Length;

            for (int i = 0; i < minLength; i++)
            {
                if (x[i] < y[i])
                    return -1;

                if (x[i] > y[i])
                    return 1;
            }

            if (x.Length < y.Length)
                return -1;

            if (x.Length > y.Length)
                return 1;

            return 0;
        }

        #endregion

        #region private

        internal static DnssecProofOfNonExistence GetValidatedProofOfNonExistence(IReadOnlyList<DnsResourceRecord> nsecRecords, string domain, DnsResourceRecordType type, bool wildcardAnswerValidation, string wildcardNextCloserName = null)
        {
            if (wildcardAnswerValidation)
            {
                // RFC 4035 §5.3.4: prove the next closer name is absent. Covering the expanded owner is not enough.
                return GetValidatedWildcardExpansionProof(nsecRecords, wildcardNextCloserName, type);
            }

            bool foundProofOfCover = false;
            string wildcardDomain = null!;

            foreach (DnsResourceRecord nsecRecord in nsecRecords)
            {
                if (nsecRecord.Type != DnsResourceRecordType.NSEC)
                    continue;

                // Only Secure NSECs may prove denial. An Insecure NSEC at a cut is not a parent-zone proof.
                if (!IsAuthenticatedDenialRecord(nsecRecord))
                    continue;

                DnsNSECRecordData nsec = (nsecRecord.RDATA as DnsNSECRecordData)!;

                if (!NsecZoneContainsName(nsecRecords, nsecRecord, nsec, domain))
                    continue;

                if (DnsDatagram.EqualsIgnoreCaseAscii(nsecRecord.Name, domain))
                {
                    //found proof of existence

                    //check if the NSEC is an "ancestor delegation"
                    if ((type != DnsResourceRecordType.DS) && nsec._isAncestorDelegation)
                        continue; //cannot prove with ancestor delegation NSEC; try next NSEC

                    return nsec.GetProofOfNonExistenceFromRecordTypes(type);
                }
                else if (IsDomainCovered(nsecRecord.Name, nsec._nextDomainName, domain))
                {
                    // A parent NSEC at a zone cut (NS, no SOA) covers every name in the child
                    // zone, but it cannot prove denial for names strictly below that cut.
                    // Keep looking: a later NSEC may still prove a name that this span does not.
                    if (AncestorDelegationCoversChildName(nsec, nsecRecord.Name, domain, type))
                        continue;

                    //found proof of cover

                    if (DnsDatagram.EndsWithIgnoreCaseAscii(nsec._nextDomainName, "." + domain))
                        return DnssecProofOfNonExistence.NoData; //domain is empty non-terminal (ENT) so proves NO DATA

                    foundProofOfCover = true;
                    wildcardDomain = GetWildcardFor(nsecRecord, domain);
                    break;
                }
            }

            if (!foundProofOfCover)
                return DnssecProofOfNonExistence.NoProof;

            //found proof of cover; so the domain does not exists but there could be a possibility of wildcard that may exist which also needs to be proved as non-existent

            //find proof for wildcard NXDomain
            foreach (DnsResourceRecord nsecRecord in nsecRecords)
            {
                if (nsecRecord.Type != DnsResourceRecordType.NSEC)
                    continue;

                if (!IsAuthenticatedDenialRecord(nsecRecord))
                    continue;

                DnsNSECRecordData nsec = (nsecRecord.RDATA as DnsNSECRecordData)!;

                if (!NsecZoneContainsName(nsecRecords, nsecRecord, nsec, wildcardDomain))
                    continue;

                if (DnsDatagram.EqualsIgnoreCaseAscii(nsecRecord.Name, wildcardDomain))
                {
                    //found proof of existence for a wildcard domain

                    //check if the NSEC is an "ancestor delegation"
                    if ((type != DnsResourceRecordType.DS) && nsec._isAncestorDelegation)
                        continue; //cannot prove with ancestor delegation NSEC; try next NSEC

                    //wildcard domain exists; find if record set exists or no data
                    return nsec.GetProofOfNonExistenceFromRecordTypes(type);
                }
                else if (IsDomainCovered(nsecRecord.Name, nsec._nextDomainName, wildcardDomain))
                {
                    // Same zone-cut rule as the original name: do not stop on the first
                    // ancestor-delegation span that happens to cover the wildcard.
                    if (AncestorDelegationCoversChildName(nsec, nsecRecord.Name, wildcardDomain, type))
                        continue;

                    //found proof of cover for wildcard domain

                    if (DnsDatagram.EndsWithIgnoreCaseAscii(nsec._nextDomainName, "." + wildcardDomain))
                        return DnssecProofOfNonExistence.NoData; //wildcard domain is empty non-terminal (ENT) so proves NO DATA

                    //proved that the actual domain does not exists since a wildcard does not exists
                    return DnssecProofOfNonExistence.NxDomain;
                }
            }

            //found no proof
            return DnssecProofOfNonExistence.NoProof;
        }

        private static DnssecProofOfNonExistence GetValidatedWildcardExpansionProof(IReadOnlyList<DnsResourceRecord> nsecRecords, string nextCloserName, DnsResourceRecordType type)
        {
            // RFC 4035 §5.3.4: a wildcard expansion is authentic only when an NSEC covers the next closer name.
            if (string.IsNullOrEmpty(nextCloserName))
                return DnssecProofOfNonExistence.NoProof;

            foreach (DnsResourceRecord nsecRecord in nsecRecords)
            {
                if (nsecRecord.Type != DnsResourceRecordType.NSEC)
                    continue;

                if (!IsAuthenticatedDenialRecord(nsecRecord))
                    continue;

                DnsNSECRecordData nsec = nsecRecord.RDATA as DnsNSECRecordData;

                if (!NsecZoneContainsName(nsecRecords, nsecRecord, nsec, nextCloserName))
                    continue;

                // A parent NSEC at a zone cut covers names below the cut, but it cannot prove them.
                if (AncestorDelegationCoversChildName(nsec, nsecRecord.Name, nextCloserName, type))
                    continue;

                if (!IsDomainCovered(nsecRecord.Name, nsec._nextDomainName, nextCloserName))
                    continue;

                // The next domain is a child of the next closer name, so that name exists as an empty non-terminal.
                if (DnsDatagram.EndsWithIgnoreCaseAscii(nsec._nextDomainName, "." + nextCloserName))
                    return DnssecProofOfNonExistence.NoProof;

                return DnssecProofOfNonExistence.NxDomain;
            }

            return DnssecProofOfNonExistence.NoProof;
        }

        // An NSEC proves names only in its own zone. A signed NSEC uses the RRSIG signer.
        // A secure signer wins over an extra bogus signer. With no signature, a span whose
        // owner and next name sit in two different deeper branches is only a common parent,
        // not one zone.
        private static bool NsecZoneContainsName(IReadOnlyList<DnsResourceRecord> records, DnsResourceRecord nsecRecord, DnsNSECRecordData nsec, string name)
        {
            if ((nsecRecord is null) || (nsec is null) || (name is null))
                return false;

            bool sawSigner = false;
            bool sawSecureSigner = false;
            bool secureSignerContainsName = false;
            bool unsignedSignerExcludesName = false;

            if (records is not null)
            {
                foreach (DnsResourceRecord record in records)
                {
                    if (record.Type != DnsResourceRecordType.RRSIG)
                        continue;

                    if (!DnsDatagram.EqualsIgnoreCaseAscii(record.Name, nsecRecord.Name))
                        continue;

                    if (record.RDATA is not DnsRRSIGRecordData rrsig)
                        continue;

                    if (rrsig.TypeCovered != DnsResourceRecordType.NSEC)
                        continue;

                    // Empty SignersName is the root zone (""), not "no signer".
                    string signerZone = rrsig.SignersName ?? "";

                    bool containsName = NameIsInZone(name, signerZone)
                        && NameIsInZone(nsecRecord.Name, signerZone)
                        && NameIsInZone(nsec._nextDomainName, signerZone);

                    if (record.DnssecStatus == DnssecStatus.Secure)
                    {
                        sawSecureSigner = true;
                        if (containsName)
                            secureSignerContainsName = true;
                    }
                    else if ((record.DnssecStatus == DnssecStatus.Unknown) || (record.DnssecStatus == DnssecStatus.Disabled))
                    {
                        sawSigner = true;
                        if (!containsName)
                            unsignedSignerExcludesName = true;
                    }
                }
            }

            if (sawSecureSigner)
                return secureSignerContainsName;

            if (sawSigner)
                return !unsignedSignerExcludesName;

            return UnsignedSpanCanProve(nsecRecord.Name, nsec._nextDomainName, name);
        }

        // Denial proofs must use cryptographically validated NSEC/NSEC3 RRsets only.
        internal static bool IsAuthenticatedDenialRecord(DnsResourceRecord record)
        {
            return (record is not null) && (record.DnssecStatus == DnssecStatus.Secure);
        }

        private static bool UnsignedSpanCanProve(string owner, string next, string name)
        {
            string zone = ClosestZone(owner, next);
            // zone "" is the root; NameIsInZone already treats it as containing every name.
            if ((zone is null) || !NameIsInZone(name, zone))
                return false;

            if (!TryChildLabel(owner, zone, out string ownerChild) || !TryChildLabel(next, zone, out string nextChild))
                return true;

            if (DnsDatagram.EqualsIgnoreCaseAscii(ownerChild, nextChild))
                return true;

            // Different children of the common parent. Same-zone sibling NSECs are only the
            // direct children (a.example.com → c.example.com). An apex in one branch with a
            // next name under another (evil.com → z.victim.com) is not one zone.
            bool ownerDirect = !HasLabelBelowChild(owner, zone, ownerChild);
            bool nextDirect = !HasLabelBelowChild(next, zone, nextChild);
            return ownerDirect && nextDirect;
        }

        private static bool TryChildLabel(string name, string zone, out string child)
        {
            child = null;

            if (string.IsNullOrEmpty(name) || DnsDatagram.EqualsIgnoreCaseAscii(name, zone))
                return false;

            if (string.IsNullOrEmpty(zone))
            {
                // Root zone: the child label is the leftmost label.
                int rootDot = name.IndexOf('.');
                child = rootDot < 0 ? name : name.Substring(0, rootDot);
                return child.Length > 0;
            }

            string suffix = "." + zone;
            if (!DnsDatagram.EndsWithIgnoreCaseAscii(name, suffix))
                return false;

            string head = name.Substring(0, name.Length - suffix.Length);
            int dot = head.LastIndexOf('.');
            child = dot < 0 ? head : head.Substring(dot + 1);
            return child.Length > 0;
        }

        private static bool HasLabelBelowChild(string name, string zone, string child)
        {
            string parent = string.IsNullOrEmpty(zone) ? child : (child + "." + zone);
            return DnsDatagram.IsNameUnder(name, parent);
        }

        private static string ClosestZone(string owner, string next)
        {
            string zone = owner ?? "";

            while (true)
            {
                if (NameIsInZone(next, zone))
                    return zone;

                int dot = zone.IndexOf('.');
                if (dot < 0)
                    return "";

                zone = zone.Substring(dot + 1);
            }
        }

        private static bool NameIsInZone(string name, string zone)
        {
            if (name is null)
                return false;

            if (string.IsNullOrEmpty(zone))
                return true;

            return DnsDatagram.EqualsIgnoreCaseAscii(name, zone) || DnsDatagram.IsNameUnder(name, zone);
        }

        private static bool AncestorDelegationCoversChildName(DnsNSECRecordData nsec, string nsecOwner, string name, DnsResourceRecordType type)
        {
            if (!nsec._isAncestorDelegation || (name is null))
                return false;

            // DS at the delegation owner is proved by this parent NSEC (exact match).
            if ((type == DnsResourceRecordType.DS) && DnsDatagram.EqualsIgnoreCaseAscii(name, nsecOwner))
                return false;

            return DnsDatagram.IsNameUnder(name, nsecOwner);
        }

        private DnssecProofOfNonExistence GetProofOfNonExistenceFromRecordTypes(DnsResourceRecordType checkType)
        {
            if ((checkType == DnsResourceRecordType.DS) && _isInsecureDelegation)
                return DnssecProofOfNonExistence.InsecureDelegation;

            // RFC 4035 §5.2 / RFC 6840 §4.4: an NSEC with the SOA bit is from the child and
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

        private static string GetWildcardFor(string nsecOwnerName, string nxDomain)
        {
            // abc.xyz.example.com
            // x.y.z.example.com
            // *.example.com
            string[] labels1 = nsecOwnerName.Split('.');
            string[] labels2 = nxDomain.Split('.');

            int minCount;

            if (labels1.Length < labels2.Length)
                minCount = labels1.Length;
            else
                minCount = labels2.Length;

            string? wildcard = null;

            for (int i = 0; i < minCount; i++)
            {
                string label1 = labels1[labels1.Length - 1 - i];
                string label2 = labels2[labels2.Length - 1 - i];

                if (DnsDatagram.EqualsIgnoreCaseAscii(label1, label2))
                {
                    if (wildcard is null)
                        wildcard = label1;
                    else
                        wildcard = label1 + "." + wildcard;
                }
                else
                {
                    break;
                }
            }

            if (wildcard is null)
                wildcard = "*";
            else
                wildcard = "*." + wildcard;

            return wildcard;
        }

        internal static IReadOnlyList<DnsResourceRecordType> ReadTypeBitMapsFrom(Stream s, int length)
        {
            List<DnsResourceRecordType> types = new List<DnsResourceRecordType>();
            int bytesRead = 0;
            int previousWindowBlockNumber = -1;

            while (bytesRead < length)
            {
                int windowBlockNumber = s.ReadByte();
                if (windowBlockNumber < 0)
                    throw new EndOfStreamException();

                if (windowBlockNumber <= previousWindowBlockNumber)
                    throw new DnsClientException("NSEC type bitmap window blocks must be in strictly increasing order.");

                previousWindowBlockNumber = windowBlockNumber;

                int bitmapLength = s.ReadByte();
                if (bitmapLength < 0)
                    throw new EndOfStreamException();

                if ((bitmapLength < 1) || (bitmapLength > 32))
                    throw new DnsClientException("NSEC type bitmap length must be between 1 and 32.");

                byte[] bitmap = s.ReadExactly(bitmapLength);

                // RFC 4034: trailing zero octets MUST be omitted from each window bitmap.
                if (bitmap[bitmapLength - 1] == 0)
                    throw new DnsClientException("NSEC type bitmap must not end with a zero octet.");

                windowBlockNumber <<= 8;

                for (int i = 0; i < bitmapLength; i++)
                {
                    int currentByte = bitmap[i];
                    int currentPosition = i * 8;

                    for (int count = 0, bitMask = 0x80; count < 8; count++, bitMask >>= 1)
                    {
                        if ((currentByte & bitMask) > 0)
                            types.Add((DnsResourceRecordType)(windowBlockNumber | (currentPosition + count)));
                    }
                }

                bytesRead += 1 + 1 + bitmapLength;
            }

            return types;
        }

        internal static void WriteTypeBitMapsTo(IReadOnlyList<DnsResourceRecordType> types, Stream s)
        {
            // -1 means the window has no types. Zero is a real bit number (for example URI, type 256).
            Span<short> windowBlockSurvey = stackalloc short[256];
            windowBlockSurvey.Fill(-1);

            foreach (DnsResourceRecordType type in types)
            {
                int value = (int)type;
                int windowBlockNumber = value >> 8;
                byte bitNumber = (byte)(value & 0xff);

                if (windowBlockSurvey[windowBlockNumber] < bitNumber)
                    windowBlockSurvey[windowBlockNumber] = bitNumber;
            }

            for (int currentWindowBlockNumber = 0; currentWindowBlockNumber < windowBlockSurvey.Length; currentWindowBlockNumber++)
            {
                int maxBits = windowBlockSurvey[currentWindowBlockNumber];
                if (maxBits >= 0)
                {
                    int bitmapLength = (int)Math.Ceiling((maxBits + 1) / 8.0);
                    byte[] bitmap = new byte[bitmapLength];

                    foreach (DnsResourceRecordType type in types)
                    {
                        int value = (int)type;
                        int windowBlockNumber = value >> 8;

                        if (windowBlockNumber == currentWindowBlockNumber)
                        {
                            byte bitNumber = (byte)(value & 0xff);
                            int i = bitNumber / 8;
                            byte count = (byte)(0x80 >> (bitNumber % 8));

                            bitmap[i] |= count;
                        }
                    }

                    s.WriteByte((byte)currentWindowBlockNumber);
                    s.WriteByte((byte)bitmapLength);
                    s.Write(bitmap, 0, bitmapLength);
                }
            }
        }

        private void Serialize()
        {
            using (MemoryStream mS = new MemoryStream())
            {
                DnsDatagram.SerializeDomainName(_nextDomainName, mS); //RFC6840: DNS names in the RDATA section of NSEC resource records are not converted to lowercase
                WriteTypeBitMapsTo(_types, mS);

                _rData = mS.ToArray();
            }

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
            _rData = s.ReadExactly(_rdLength);

            using (MemoryStream mS = new MemoryStream(_rData))
            {
                //RFC 4034 section 4.1.1: Next Domain Name MUST NOT be compressed.
                _nextDomainName = DnsDatagram.DeserializeDomainName(mS, allowCompression: false);
                _types = ReadTypeBitMapsFrom(mS, (int)(mS.Length - mS.Position));
            }

            CheckForDelegation();
        }

        protected override void WriteRecordData(Stream s, List<DnsDomainOffset>? domainEntries, bool canonicalForm)
        {
            s.Write(_rData);
        }

        #endregion

        #region internal

        internal static async Task<DnsNSECRecordData> FromZoneFileEntryAsync(ZoneFile zoneFile)
        {
            Stream? rdata = await zoneFile.GetRData();
            if (rdata is not null)
                return new DnsNSECRecordData(rdata);

            string nextDomainName = await zoneFile.PopDomainAsync();

            List<DnsResourceRecordType> types = new List<DnsResourceRecordType>();

            do
            {
                string? type = await zoneFile.PopItemAsync();
                if (type is null)
                    break;

                types.Add(Enum.Parse<DnsResourceRecordType>(type, true));
            }
            while (true);

            return new DnsNSECRecordData(nextDomainName, types);
        }

        internal override string ToZoneFileEntry(string? originDomain = null)
        {
            string str = DnsResourceRecord.GetRelativeDomainName(_nextDomainName, originDomain);

            foreach (DnsResourceRecordType type in _types)
                str += " " + type.ToString();

            return str;
        }

        #endregion

        #region public

        public override bool Equals(object? obj)
        {
            if (obj is null)
                return false;

            if (ReferenceEquals(this, obj))
                return true;

            if (obj is DnsNSECRecordData other)
            {
                if (!DnsDatagram.EqualsIgnoreCaseAscii(_nextDomainName, other._nextDomainName))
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
            hash.Add(DnsDatagram.GetHashCodeIgnoreCaseAscii(_nextDomainName));

            foreach (DnsResourceRecordType type in _types)
                hash.Add(type);

            return hash.ToHashCode();
        }

        public override void SerializeTo(Utf8JsonWriter jsonWriter)
        {
            jsonWriter.WriteStartObject();

            jsonWriter.WriteString("NextDomainName", _nextDomainName);

            jsonWriter.WritePropertyName("Types");
            jsonWriter.WriteStartArray();

            foreach (DnsResourceRecordType type in _types)
                jsonWriter.WriteStringValue(type.ToString());

            jsonWriter.WriteEndArray();

            jsonWriter.WriteEndObject();
        }

        #endregion

        #region properties

        public string NextDomainName
        { get { return _nextDomainName; } }

        public IReadOnlyList<DnsResourceRecordType> Types
        { get { return _types; } }

        public override int UncompressedLength
        { get { return _rData.Length; } }

        #endregion
    }
}
