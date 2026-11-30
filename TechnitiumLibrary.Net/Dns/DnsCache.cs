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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.Net.Dns
{
    //Negative Caching of DNS Queries (DNS NCACHE) 
    //https://datatracker.ietf.org/doc/html/rfc2308

    public class DnsCache : IDnsCache
    {
        #region variables

        readonly static DnsCacheEntry ROOT_CACHE_ENTRY = DnsCacheEntry.GetRootCacheEntry();

        const uint FAILURE_RECORD_TTL = 10u;
        public const uint FAILURE_RECORD_TTL_MIN = 1u;
        public const uint FAILURE_RECORD_TTL_MAX = 300u;
        const uint NEGATIVE_RECORD_TTL = 300u;
        const uint MINIMUM_RECORD_TTL = 10u;
        const uint MAXIMUM_RECORD_TTL = 3600u;
        const uint SERVE_STALE_TTL = 0u; //serve stale not supported directly
        const uint SERVE_STALE_TTL_MAX = 7 * 24 * 60 * 60; //7 days cap on serve stale
        const uint SERVE_STALE_ANSWER_TTL = 30u; //as per https://www.rfc-editor.org/rfc/rfc8767.html suggestion
        const uint SERVE_STALE_ANSWER_TTL_MAX = 300; //5 mins

        uint _failureRecordTtl;
        uint _negativeRecordTtl;
        uint _minimumRecordTtl;
        uint _maximumRecordTtl;
        uint _serveStaleTtl;
        uint _serveStaleAnswerTtl;

        public const int DEFAULT_MAX_ENTRIES = 10000;

        static readonly string ROOT_CACHE_KEY = GetCacheKey("", DnsClass.IN);

        readonly ConcurrentDictionary<string, DnsCacheEntry> _cache = new ConcurrentDictionary<string, DnsCacheEntry>(1, 5);
        readonly object _cacheInsertLock = new object();
        int _maxEntries = DEFAULT_MAX_ENTRIES;
        bool _allowPrivateGlue;

        #endregion

        #region constructor

        public DnsCache()
            : this(FAILURE_RECORD_TTL, NEGATIVE_RECORD_TTL, MINIMUM_RECORD_TTL, MAXIMUM_RECORD_TTL, SERVE_STALE_TTL, SERVE_STALE_ANSWER_TTL)
        {
            //cache root hints to avoid priming query for casual recursive resolution tasks
            _cache[GetCacheKey("", DnsClass.IN)] = ROOT_CACHE_ENTRY;
        }

        protected DnsCache(uint failureRecordTtl, uint negativeRecordTtl, uint minimumRecordTtl, uint maximumRecordTtl, uint serveStaleTtl, uint serveStaleAnswerTtl)
        {
            FailureRecordTtl = failureRecordTtl;
            _negativeRecordTtl = negativeRecordTtl;
            _minimumRecordTtl = minimumRecordTtl;
            _maximumRecordTtl = maximumRecordTtl;
            _serveStaleTtl = serveStaleTtl;
            _serveStaleAnswerTtl = serveStaleAnswerTtl;
        }

        #endregion

        #region protected

        protected virtual void CacheRecords(IReadOnlyList<DnsResourceRecord> resourceRecords, NetworkAddress? eDnsClientSubnet, DnsDatagramMetadata? responseMetadata)
        {
            if (resourceRecords.Count == 1)
            {
                DnsResourceRecord resourceRecord = resourceRecords[0];

                if (resourceRecord.Type == DnsResourceRecordType.DNAME)
                    return; //DnsCache does not support DNAME

                DnsCacheEntry entry = GetOrAddCacheEntry(GetCacheKey(resourceRecord.Name, resourceRecord.Class, eDnsClientSubnet), 1);

                entry.SetRecords(resourceRecords);
            }
            else
            {
                Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> cacheEntries = DnsResourceRecord.GroupRecords(resourceRecords);

                //add grouped entries into cache
                foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> cacheEntry in cacheEntries)
                {
                    bool foundDNAME = false;

                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> cacheTypeEntry in cacheEntry.Value)
                    {
                        if (cacheTypeEntry.Key == DnsResourceRecordType.DNAME)
                        {
                            foundDNAME = true;
                            break;
                        }
                    }

                    if (foundDNAME)
                        continue; //DnsCache does not support DNAME

                    Dictionary<DnsClass, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> recordsByClass = new Dictionary<DnsClass, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>();

                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> cacheTypeEntry in cacheEntry.Value)
                    {
                        foreach (DnsResourceRecord record in cacheTypeEntry.Value)
                        {
                            if (!recordsByClass.TryGetValue(record.Class, out Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> recordsByType))
                            {
                                recordsByType = new Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>();
                                recordsByClass.Add(record.Class, recordsByType);
                            }

                            if (!recordsByType.TryGetValue(record.Type, out List<DnsResourceRecord> records))
                            {
                                records = new List<DnsResourceRecord>();
                                recordsByType.Add(record.Type, records);
                            }

                            records.Add(record);
                        }
                    }

                    foreach (KeyValuePair<DnsClass, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> classEntry in recordsByClass)
                    {
                        //GroupRecords already lowercased the owner name. The class keeps IN and CH from sharing an entry.
                        DnsCacheEntry entry = GetOrAddCacheEntry(GetCacheKey(cacheEntry.Key, classEntry.Key, eDnsClientSubnet), classEntry.Value.Count);

                        foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> cacheTypeEntry in classEntry.Value)
                            entry.SetRecords(cacheTypeEntry.Value);
                    }
                }
            }
        }

        protected static DnsResourceRecordInfo GetRecordInfo(DnsResourceRecord record)
        {
            if (record.Tag is not DnsResourceRecordInfo recordInfo)
            {
                recordInfo = new DnsResourceRecordInfo();
                record.Tag = recordInfo;
            }

            return recordInfo;
        }

        #endregion

        #region private

        private DnsCacheEntry GetOrAddCacheEntry(string key, int capacity)
        {
            if (_cache.TryGetValue(key, out DnsCacheEntry existing))
                return existing;

            lock (_cacheInsertLock)
            {
                //re-check under lock; only inserts of new keys serialize here so the cap holds even with concurrent writers
                if (_cache.TryGetValue(key, out existing))
                    return existing;

                MakeRoomForNewEntry();

                return _cache.GetOrAdd(key, delegate (string k)
                {
                    return new DnsCacheEntry(capacity);
                });
            }
        }

        private void MakeRoomForNewEntry()
        {
            int maxEntries = _maxEntries;
            if (maxEntries < 1)
                return; //unlimited

            if (_cache.Count < maxEntries)
                return;

            //1. drop expired entries first
            RemoveExpiredEntries();

            if (_cache.Count < maxEntries)
                return;

            //2. still full: evict a batch (~10%) so the scan cost is amortized across many inserts; ECS-scoped variants go first, root hints are kept
            int target = maxEntries - Math.Max(1, maxEntries / 10);
            if (target < 0)
                target = 0;

            EvictEntries(target, scopedOnly: true);

            if (_cache.Count > target)
                EvictEntries(target, scopedOnly: false);

            //never leave the cache full: always make room for the entry about to be added
            if (_cache.Count >= maxEntries)
                EvictEntries(maxEntries - 1, scopedOnly: false);
        }

        private void EvictEntries(int targetCount, bool scopedOnly)
        {
            foreach (KeyValuePair<string, DnsCacheEntry> entry in _cache)
            {
                if (_cache.Count <= targetCount)
                    return;

                if (entry.Key.Equals(ROOT_CACHE_KEY, StringComparison.Ordinal))
                    continue; //preserve root hints

                if (scopedOnly && !IsEcsScopedCacheKey(entry.Key))
                    continue;

                _cache.TryRemove(entry.Key, out _);
            }
        }

        private static bool IsEcsScopedCacheKey(string key)
        {
            //unscoped key is "name\0class"; scoped adds a second "\0address/prefix"
            int first = key.IndexOf('\0');
            return (first > -1) && (key.IndexOf('\0', first + 1) > -1);
        }

        private int RemoveExpiredEntries()
        {
            int removedEntries = 0;

            foreach (KeyValuePair<string, DnsCacheEntry> entry in _cache)
            {
                removedEntries += entry.Value.RemoveExpiredRecords();

                if (entry.Value.IsEmpty)
                    _cache.TryRemove(entry.Key, out _); //remove empty entry
            }

            return removedEntries;
        }

        private static string GetCacheKey(string name, DnsClass dnsClass, NetworkAddress ecsScope = null)
        {
            //Scope 0 is global: the answer is safe for every client and keeps the unscoped key.
            string key = DnsDatagram.ToLowerInvariantAscii(name) + "\0" + (ushort)dnsClass;

            if ((ecsScope is not null) && (ecsScope.PrefixLength > 0))
                key += "\0" + ecsScope.Address + "/" + ecsScope.PrefixLength;

            return key;
        }

        private static NetworkAddress GetQueryClientSubnet(DnsDatagram request)
        {
            EDnsClientSubnetOptionData ecs = request?.GetEDnsClientSubnetOption();
            if ((ecs is null) || (ecs.SourcePrefixLength == 0))
                return null;

            return new NetworkAddress(ecs.Address, ecs.SourcePrefixLength);
        }

        private bool TryGetCacheEntry(string name, DnsClass dnsClass, NetworkAddress queryPrefix, DnsResourceRecordType qtype, bool skipSpecialCacheRecord, out DnsCacheEntry entry)
        {
            //A cached scope covers the query when it is the same length or shorter and contains the query address.
            //An entry for a different qtype must not hide a shorter prefix or the global name.
            if ((queryPrefix is not null) && (queryPrefix.PrefixLength > 0))
            {
                for (int prefixLength = queryPrefix.PrefixLength; prefixLength >= 1; prefixLength--)
                {
                    NetworkAddress scope = new NetworkAddress(queryPrefix.Address, (byte)prefixLength);
                    if (_cache.TryGetValue(GetCacheKey(name, dnsClass, scope), out entry) && (entry.QueryRecords(qtype, skipSpecialCacheRecord).Count > 0))
                        return true;
                }
            }

            if (_cache.TryGetValue(GetCacheKey(name, dnsClass), out entry) && (entry.QueryRecords(qtype, skipSpecialCacheRecord).Count > 0))
                return true;

            entry = null;
            return false;
        }

        internal static string GetParentZone(string domain, bool returnRoot = false)
        {
            if (domain.Length > 0)
            {
                int i = domain.IndexOf('.');
                if (i > -1)
                    return domain.Substring(i + 1);

                if (returnRoot)
                    return string.Empty;
            }

            return null;
        }

        internal static bool IsNegativeCacheAuthentic(IReadOnlyList<DnsResourceRecord> answer, IReadOnlyList<DnsResourceRecord> authority)
        {
            // Same negative AD rule as DnsClient.IsValidatedResponseAuthentic:
            // SOA and an NSEC or NSEC3 denial, with every non-RRSIG record Secure.
            if ((answer is not null) && (answer.Count > 0) && !AreAnswersAuthentic(answer))
                return false;

            if (!AuthorityHasType(authority, DnsResourceRecordType.SOA))
                return false;

            if (!AuthorityHasType(authority, DnsResourceRecordType.NSEC) && !AuthorityHasType(authority, DnsResourceRecordType.NSEC3))
                return false;

            return AreAnswersAuthentic(authority);
        }

        private static bool AuthorityHasType(IReadOnlyList<DnsResourceRecord> records, DnsResourceRecordType type)
        {
            if (records is null)
                return false;

            foreach (DnsResourceRecord record in records)
            {
                if (record.Type == type)
                    return true;
            }

            return false;
        }

        private static bool AreAnswersAuthentic(IReadOnlyList<DnsResourceRecord> answers)
        {
            // AD is set only when every non-RRSIG answer is Secure.
            // An empty answer section leaves AD clear. RRSIG status does not affect AD.
            if ((answers is null) || (answers.Count == 0))
                return false;

            bool sawNonRrsig = false;

            foreach (DnsResourceRecord answer in answers)
            {
                if (answer.Type == DnsResourceRecordType.RRSIG)
                    continue;

                if (answer.DnssecStatus != DnssecStatus.Secure)
                    return false;

                sawNonRrsig = true;
            }

            return sawNonRrsig;
        }

        //RFC 2308 §3 / RFC 9077: SOA, NSEC/NSEC3, and covering RRSIGs use min(SOA TTL, SOA MINIMUM)
        private static IReadOnlyList<DnsResourceRecord> WithNegativeCacheTtl(IReadOnlyList<DnsResourceRecord> records)
        {
            DnsResourceRecord soaRecord = null;

            foreach (DnsResourceRecord record in records)
            {
                if (record.Type == DnsResourceRecordType.SOA)
                {
                    soaRecord = record;
                    break;
                }
            }

            if ((soaRecord is null) || (soaRecord.RDATA is not DnsSOARecordData soa))
                return records;

            uint negativeTtl = Math.Min(soaRecord.OriginalTtlValue, soa.Minimum);
            DnsResourceRecord[] copy = new DnsResourceRecord[records.Count];
            bool changed = false;

            for (int i = 0; i < records.Count; i++)
            {
                DnsResourceRecord record = records[i];

                if (UsesNegativeCacheTtl(record) && (record.OriginalTtlValue != negativeTtl))
                {
                    DnsResourceRecord clamped = new DnsResourceRecord(record.Name, record.Type, record.Class, negativeTtl, record.RDATA) { Tag = record.Tag };
                    clamped.SetDnssecStatus(record.DnssecStatus, true);
                    copy[i] = clamped;
                    changed = true;
                }
                else
                {
                    copy[i] = record;
                }
            }

            return changed ? copy : records;
        }

        private static bool UsesNegativeCacheTtl(DnsResourceRecord record)
        {
            switch (record.Type)
            {
                case DnsResourceRecordType.SOA:
                case DnsResourceRecordType.NSEC:
                case DnsResourceRecordType.NSEC3:
                    return true;

                case DnsResourceRecordType.RRSIG:
                    if (record.RDATA is DnsRRSIGRecordData rrsig)
                    {
                        switch (rrsig.TypeCovered)
                        {
                            case DnsResourceRecordType.SOA:
                            case DnsResourceRecordType.NSEC:
                            case DnsResourceRecordType.NSEC3:
                                return true;
                        }
                    }

                    return false;

                default:
                    return false;
            }
        }

        private DnsDatagram PrepareNegativeCacheResponse(DnsDatagram response)
        {
            IReadOnlyList<DnsResourceRecord> clampedAuthority = WithNegativeCacheTtl(response.Authority);
            if (!ReferenceEquals(clampedAuthority, response.Authority))
            {
                foreach (DnsResourceRecord record in clampedAuthority)
                    record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                return response.CloneInternal(authority: clampedAuthority);
            }

            return response;
        }

        private void InternalCacheRecords(IReadOnlyList<DnsResourceRecord> resourceRecords, NetworkAddress eDnsClientSubnet, DnsDatagramMetadata responseMetadata)
        {
            foreach (DnsResourceRecord resourceRecord in resourceRecords)
            {
                resourceRecord.NormalizeName();

                IReadOnlyList<DnsResourceRecord>? glueRecords = GetRecordInfo(resourceRecord).GlueRecords;
                if (glueRecords is not null)
                {
                    foreach (DnsResourceRecord glueRecord in glueRecords)
                        glueRecord.NormalizeName();
                }
            }

            CacheRecords(resourceRecords, eDnsClientSubnet, responseMetadata);
        }

        private IReadOnlyList<DnsResourceRecord> GetClosestReferralNameServers(string domain, DnsClass dnsClass, bool dnssecOk, NetworkAddress queryPrefix)
        {
            domain = DnsDatagram.ToLowerInvariantAscii(domain);

            do
            {
                if (TryGetCacheEntry(domain, dnsClass, queryPrefix, DnsResourceRecordType.PARENT_NS, true, out DnsCacheEntry entry))
                {
                    IReadOnlyList<DnsResourceRecord> records = entry.QueryRecords(DnsResourceRecordType.PARENT_NS, true);
                    if ((records.Count > 0) && (records[0].Type == DnsResourceRecordType.NS))
                    {
                        if (dnssecOk)
                        {
                            if (records[0].DnssecStatus != DnssecStatus.Disabled) //dont return NS records for Disabled status since DO flag is set
                                return AddDSRecordsTo(entry, records);
                        }
                        else
                        {
                            return records;
                        }
                    }
                }

                domain = GetParentZone(domain, true)!;
            }
            while (domain is not null);

            return null;
        }

        private static IReadOnlyList<DnsResourceRecord> AddDSRecordsTo(DnsCacheEntry entry, IReadOnlyList<DnsResourceRecord> nsRecords)
        {
            IReadOnlyList<DnsResourceRecord> records = entry.QueryRecords(DnsResourceRecordType.DS, true);
            if ((records.Count > 0) && (records[0].Type == DnsResourceRecordType.DS))
            {
                List<DnsResourceRecord> newNSRecords = new List<DnsResourceRecord>(nsRecords.Count + records.Count + 1);

                newNSRecords.AddRange(nsRecords);
                newNSRecords.AddRange(records);

                IReadOnlyList<DnsResourceRecord>? rrsigRecords = GetRecordInfo(records[0]).RRSIGRecords;
                if (rrsigRecords is not null)
                    newNSRecords.AddRange(rrsigRecords);

                return newNSRecords;
            }

            //no DS records found check for NSEC records
            IReadOnlyList<DnsResourceRecord>? nsecRecords = GetRecordInfo(nsRecords[0]).NSECRecords;
            if (nsecRecords is not null)
            {
                List<DnsResourceRecord> newNSRecords = new List<DnsResourceRecord>(nsRecords.Count + (nsecRecords.Count * 2));

                newNSRecords.AddRange(nsRecords);

                foreach (DnsResourceRecord nsecRecord in nsecRecords)
                {
                    newNSRecords.Add(nsecRecord);

                    IReadOnlyList<DnsResourceRecord>? rrsigRecords = GetRecordInfo(nsecRecord).RRSIGRecords;
                    if (rrsigRecords is not null)
                        newNSRecords.AddRange(rrsigRecords);
                }

                return newNSRecords;
            }

            //found nothing; return original NS records
            return nsRecords;
        }

        private void ResolveCNAME(DnsQuestionRecord question, DnsResourceRecord lastCNAME, List<DnsResourceRecord> answerRecords, NetworkAddress queryPrefix)
        {
            int queryCount = 0;

            do
            {
                string cnameDomain = (lastCNAME.RDATA as DnsCNAMERecordData).Domain;
                if (DnsDatagram.EqualsIgnoreCaseAscii(lastCNAME.Name, cnameDomain))
                    break; //loop detected

                if (!TryGetCacheEntry(cnameDomain, question.Class, queryPrefix, question.Type, true, out DnsCacheEntry entry))
                    break;

                IReadOnlyList<DnsResourceRecord> records = entry.QueryRecords(question.Type, true);
                if (records.Count < 1)
                    break;

                DnsResourceRecord lastRR = records[records.Count - 1];
                if (lastRR.Type != DnsResourceRecordType.CNAME)
                {
                    answerRecords.AddRange(records);
                    break; //cname was resolved
                }

                foreach (DnsResourceRecord answerRecord in answerRecords)
                {
                    if (answerRecord.Type != DnsResourceRecordType.CNAME)
                        continue;

                    if (answerRecord.RDATA.Equals(lastRR.RDATA))
                        return; //loop detected
                }

                answerRecords.AddRange(records);

                lastCNAME = lastRR;
            }
            while (++queryCount < DnsClient.MAX_CNAME_HOPS);
        }

        // Zone used to judge MX/SRV/SVCB glue when the serving zone is unknown (forwarder responses): the answer owner name without its leading service labels (e.g. _sip._tcp.example.com -> example.com).
        internal static string GetGlueOwnerZone(string ownerName)
        {
            int start = 0;

            while ((start < ownerName.Length) && (ownerName[start] == '_'))
            {
                int dot = ownerName.IndexOf('.', start);
                if (dot < 0)
                    return "";

                start = dot + 1;
            }

            return ownerName.Substring(start);
        }

        internal static bool IsNameInZone(string name, string zone)
        {
            if (zone.Length == 0)
                return true;

            return DnsDatagram.EqualsIgnoreCaseAscii(name, zone) || DnsDatagram.IsNameUnder(name, zone);
        }

        // Glue from the Additional section of an MX/SRV/SVCB answer is only kept when it is DNSSEC validated or lies inside the zone that served the answer, so a server cannot plant addresses for names it is not authoritative for.
        internal static bool IsGlueInBailiwick(DnsResourceRecord additional, string answerOwnerName, string? zoneCut)
        {
            if (additional.DnssecStatus == DnssecStatus.Secure)
                return true;

            return IsNameInZone(additional.Name, zoneCut ?? GetGlueOwnerZone(answerOwnerName));
        }

        private List<DnsResourceRecord> GetAdditionalRecords(IReadOnlyList<DnsResourceRecord> refRecords, NetworkAddress queryPrefix)
        {
            List<DnsResourceRecord> additionalRecords = new List<DnsResourceRecord>();

            foreach (DnsResourceRecord refRecord in refRecords)
            {
                switch (refRecord.Type)
                {
                    case DnsResourceRecordType.NS:
                        DnsNSRecordData? nsRecord = refRecord.RDATA as DnsNSRecordData;
                        if (nsRecord is not null)
                            ResolveAdditionalRecords(refRecord, nsRecord.NameServer, additionalRecords, queryPrefix);

                        break;

                    case DnsResourceRecordType.MX:
                        DnsMXRecordData? mxRecord = refRecord.RDATA as DnsMXRecordData;
                        if (mxRecord is not null)
                            ResolveAdditionalRecords(refRecord, mxRecord.Exchange, additionalRecords, queryPrefix);

                        break;

                    case DnsResourceRecordType.SRV:
                        DnsSRVRecordData? srvRecord = refRecord.RDATA as DnsSRVRecordData;
                        if (srvRecord is not null)
                            ResolveAdditionalRecords(refRecord, srvRecord.Target, additionalRecords, queryPrefix);

                        break;
                }
            }

            return additionalRecords;
        }

        private void ResolveAdditionalRecords(DnsResourceRecord refRecord, string domain, List<DnsResourceRecord> additionalRecords, NetworkAddress queryPrefix)
        {
            IReadOnlyList<DnsResourceRecord>? glueRecords = GetRecordInfo(refRecord).GlueRecords;
            if (glueRecords is not null)
            {
                bool added = false;

                foreach (DnsResourceRecord glueRecord in glueRecords)
                {
                    if (!glueRecord.IsStale)
                    {
                        added = true;
                        additionalRecords.Add(glueRecord);
                    }
                }

                if (added)
                    return;
            }

            if (TryGetCacheEntry(domain, refRecord.Class, queryPrefix, DnsResourceRecordType.A, true, out DnsCacheEntry addressEntry))
            {
                IReadOnlyList<DnsResourceRecord> glueAs = addressEntry.QueryRecords(DnsResourceRecordType.A, true);
                if ((glueAs.Count > 0) && (glueAs[0].Type == DnsResourceRecordType.A))
                    additionalRecords.AddRange(glueAs);
            }

            if (TryGetCacheEntry(domain, refRecord.Class, queryPrefix, DnsResourceRecordType.AAAA, true, out DnsCacheEntry address6Entry))
            {
                IReadOnlyList<DnsResourceRecord> glueAAAAs = address6Entry.QueryRecords(DnsResourceRecordType.AAAA, true);
                if ((glueAAAAs.Count > 0) && (glueAAAAs[0].Type == DnsResourceRecordType.AAAA))
                    additionalRecords.AddRange(glueAAAAs);
            }
        }

        #endregion

        #region public

        public virtual Task<DnsDatagram?> QueryAsync(DnsDatagram request, bool serveStale = false, bool findClosestNameServers = false, bool resetExpiry = false)
        {
            DnsQuestionRecord question = request.Question[0];
            NetworkAddress queryPrefix = GetQueryClientSubnet(request);

            DnsResourceRecordType qtype;

            switch (question.Type)
            {
                case DnsResourceRecordType.NS:
                    qtype = DnsResourceRecordType.CHILD_NS;
                    break;

                case DnsResourceRecordType.PARENT_NS:
                    qtype = DnsResourceRecordType.NS;
                    break;

                default:
                    qtype = question.Type;
                    break;
            }

            if (TryGetCacheEntry(question.Name, question.Class, queryPrefix, qtype, false, out DnsCacheEntry entry))
            {
                IReadOnlyList<DnsResourceRecord> answers = entry.QueryRecords(qtype, false);
                if (answers.Count > 0)
                {
                    DnsResourceRecord firstRR = answers[0];

                    if (firstRR.RDATA is DnsSpecialCacheRecordData dnsSpecialCacheRecord)
                    {
                        if (request.DnssecOk)
                        {
                            foreach (DnsResourceRecord originalAuthority in dnsSpecialCacheRecord.OriginalAuthority)
                            {
                                if (originalAuthority.DnssecStatus == DnssecStatus.Disabled)
                                    goto beforeFindClosestNameServers; //dont return answer with disabled status since DO flag is set
                            }

                            bool authenticData;

                            switch (dnsSpecialCacheRecord.Type)
                            {
                                case DnsSpecialCacheRecordType.NegativeCache:
                                    if (request.CheckingDisabled)
                                        authenticData = IsNegativeCacheAuthentic(dnsSpecialCacheRecord.OriginalAnswer, dnsSpecialCacheRecord.OriginalAuthority);
                                    else
                                        authenticData = IsNegativeCacheAuthentic(dnsSpecialCacheRecord.Answer, dnsSpecialCacheRecord.Authority);
                                    break;

                                default:
                                    authenticData = false;
                                    break;
                            }

                            if (request.CheckingDisabled)
                                return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, authenticData, true, dnsSpecialCacheRecord.OriginalRCODE, request.Question, dnsSpecialCacheRecord.OriginalAnswer, dnsSpecialCacheRecord.OriginalAuthority, dnsSpecialCacheRecord.OriginalAdditional, request.EDNS!.UdpPayloadSize, EDnsHeaderFlags.DNSSEC_OK, dnsSpecialCacheRecord.EDnsOptions));
                            else
                                return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, authenticData, false, dnsSpecialCacheRecord.RCODE, request.Question, dnsSpecialCacheRecord.Answer, dnsSpecialCacheRecord.Authority, null, request.EDNS!.UdpPayloadSize, EDnsHeaderFlags.DNSSEC_OK, dnsSpecialCacheRecord.EDnsOptions));
                        }
                        else
                        {
                            if (request.CheckingDisabled)
                                return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, true, dnsSpecialCacheRecord.OriginalRCODE, request.Question, dnsSpecialCacheRecord.OriginalNoDnssecAnswer, dnsSpecialCacheRecord.OriginalNoDnssecAuthority, dnsSpecialCacheRecord.OriginalAdditional, request.EDNS is null ? ushort.MinValue : request.EDNS.UdpPayloadSize, EDnsHeaderFlags.None, dnsSpecialCacheRecord.EDnsOptions));
                            else
                                return Task.FromResult<DnsDatagram?>(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, false, dnsSpecialCacheRecord.RCODE, request.Question, dnsSpecialCacheRecord.NoDnssecAnswer, dnsSpecialCacheRecord.NoDnssecAuthority, null, request.EDNS is null ? ushort.MinValue : request.EDNS.UdpPayloadSize, EDnsHeaderFlags.None, dnsSpecialCacheRecord.EDnsOptions));
                        }
                    }

                    DnsResourceRecord lastRR = answers[answers.Count - 1];
                    if ((lastRR.Type != question.Type) && (lastRR.Type == DnsResourceRecordType.CNAME) && (question.Type != DnsResourceRecordType.ANY))
                    {
                        List<DnsResourceRecord> newAnswers = new List<DnsResourceRecord>(answers.Count + 3);
                        newAnswers.AddRange(answers);

                        ResolveCNAME(question, lastRR, newAnswers, queryPrefix);

                        answers = newAnswers;
                    }

                    IReadOnlyList<DnsResourceRecord>? authority = null;

                    if (request.DnssecOk)
                    {
                        //DNSSEC enabled
                        foreach (DnsResourceRecord answer in answers)
                        {
                            if (answer.DnssecStatus == DnssecStatus.Disabled)
                                goto beforeFindClosestNameServers; //dont return answer when status is disabled since DO flag is set
                        }

                        //insert RRSIG records
                        List<DnsResourceRecord> newAnswers = new List<DnsResourceRecord>(answers.Count * 2);
                        List<DnsResourceRecord>? newAuthority = null;

                        foreach (DnsResourceRecord answer in answers)
                        {
                            newAnswers.Add(answer);

                            DnsResourceRecordInfo answerRecordInfo = GetRecordInfo(answer);

                            IReadOnlyList<DnsResourceRecord>? rrsigRecords = answerRecordInfo.RRSIGRecords;
                            if (rrsigRecords is not null)
                            {
                                newAnswers.AddRange(rrsigRecords);

                                foreach (DnsResourceRecord rrsigRecord in rrsigRecords)
                                {
                                    if (!DnsRRSIGRecordData.IsWildcard(rrsigRecord))
                                        continue;

                                    //add NSEC/NSEC3 for the wildcard proof
                                    if (newAuthority is null)
                                        newAuthority = new List<DnsResourceRecord>(2);

                                    IReadOnlyList<DnsResourceRecord>? nsecRecords = answerRecordInfo.NSECRecords;
                                    if (nsecRecords is not null)
                                    {
                                        foreach (DnsResourceRecord nsecRecord in nsecRecords)
                                        {
                                            newAuthority.Add(nsecRecord);

                                            IReadOnlyList<DnsResourceRecord>? nsecRRSIGRecords = GetRecordInfo(nsecRecord).RRSIGRecords;
                                            if (nsecRRSIGRecords is not null)
                                                newAuthority.AddRange(nsecRRSIGRecords);
                                        }
                                    }
                                }
                            }
                        }

                        answers = newAnswers;
                        authority = newAuthority;
                    }

                    IReadOnlyList<DnsResourceRecord>? additional = null;

                    switch (question.Type)
                    {
                        case DnsResourceRecordType.NS:
                        case DnsResourceRecordType.MX:
                        case DnsResourceRecordType.SRV:
                            additional = GetAdditionalRecords(answers, queryPrefix);
                            break;
                    }

                    //RFC 4035 §3.2.3: AD requires Answer and Authority RRsets to be authentic
                    bool sectionsAuthentic = AreAnswersAuthentic(answers);
                    if (sectionsAuthentic && (authority is not null) && (authority.Count > 0))
                        sectionsAuthentic = AreAnswersAuthentic(authority);

                    return Task.FromResult(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, sectionsAuthentic, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, answers, authority, additional));
                }
            }

        beforeFindClosestNameServers:

            if (findClosestNameServers)
            {
                string? domain;

                if (question.Type == DnsResourceRecordType.DS)
                {
                    //find parent zone NS
                    domain = GetParentZone(question.Name);
                    if (domain is null)
                        return Task.FromResult<DnsDatagram?>(null); //dont find NS for root
                }
                else
                {
                    domain = question.Name;
                }

                IReadOnlyList<DnsResourceRecord> closestAuthority = GetClosestReferralNameServers(domain, question.Class, request.DnssecOk, queryPrefix);
                if (closestAuthority is not null)
                {
                    IReadOnlyList<DnsResourceRecord> additionalRecords = GetAdditionalRecords(closestAuthority, queryPrefix);

                    //RFC 4035 §3.2.3: AD requires every Authority RRset to be authentic, not only the first NS
                    return Task.FromResult(new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, AreAnswersAuthentic(closestAuthority), request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, closestAuthority, additionalRecords));
                }
            }

            return Task.FromResult<DnsDatagram?>(null);
        }

        public void CacheResponse(DnsDatagram response, bool isDnssecBadCache = false, string? zoneCut = null)
        {
            if (!response.IsResponse || response.Truncation || (response.Question.Count == 0))
                return; //ineligible response

            //set expiry for all records
            {
                foreach (DnsResourceRecord record in response.Answer)
                    record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                foreach (DnsResourceRecord record in response.Authority)
                    record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                foreach (DnsResourceRecord record in response.Additional)
                {
                    if (record.Type == DnsResourceRecordType.OPT)
                        continue;

                    record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);
                }
            }

            //read ECS
            NetworkAddress? eDnsClientSubnet = null;
            EDnsClientSubnetOptionData? ecs = response.GetEDnsClientSubnetOption();
            if (ecs is not null)
                eDnsClientSubnet = new NetworkAddress(ecs.Address, Math.Min(ecs.SourcePrefixLength, ecs.ScopePrefixLength));

            if (isDnssecBadCache)
            {
                //cache as bad cache record with failure TTL; RFC 8767 serve-stale does not apply to failure/bad cache
                foreach (DnsQuestionRecord question in response.Question)
                {
                    DnsResourceRecord record = new DnsResourceRecord(question.Name, question.Type, question.Class, _failureRecordTtl, new DnsSpecialCacheRecordData(DnsSpecialCacheRecordType.BadCache, response));
                    record.SetExpiry(FAILURE_RECORD_TTL_MIN, FAILURE_RECORD_TTL_MAX, 0, 0);

                    InternalCacheRecords(new DnsResourceRecord[] { record }, eDnsClientSubnet, response.Metadata);
                }

                return;
            }

            if (response.IsBlockedResponse())
            {
                uint ttl = uint.MaxValue;

                foreach (DnsResourceRecord answer in response.Answer)
                {
                    if (answer.TTL < ttl)
                        ttl = answer.TTL;
                }

                if (ttl == uint.MaxValue)
                    ttl = _negativeRecordTtl;

                //cache as negative record
                foreach (DnsQuestionRecord question in response.Question)
                {
                    response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.BlockedByUpstreamDnsServer, question.Name.ToLowerInvariant() + " was blocked by " + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "upstream server" : response.Metadata.NameServer.ToString()));

                    DnsResourceRecord record = new DnsResourceRecord(question.Name, question.Type, question.Class, ttl, new DnsSpecialCacheRecordData(DnsSpecialCacheRecordType.BlockedCache, response));
                    record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                    InternalCacheRecords([record], eDnsClientSubnet, response.Metadata);
                }

                return;
            }

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                case DnsResponseCode.NxDomain:
                case DnsResponseCode.YXDomain:
                    //cache response after this switch
                    break;

                default:
                    //cache as failure record; RFC 8767 serve-stale does not apply to failure/bad cache
                    foreach (DnsQuestionRecord question in response.Question)
                    {
                        DnsResourceRecord record = new DnsResourceRecord(question.Name, question.Type, question.Class, _failureRecordTtl, new DnsSpecialCacheRecordData(DnsSpecialCacheRecordType.FailureCache, response));
                        record.SetExpiry(FAILURE_RECORD_TTL_MIN, FAILURE_RECORD_TTL_MAX, 0, 0);

                        InternalCacheRecords(new DnsResourceRecord[] { record }, eDnsClientSubnet, response.Metadata);
                    }

                    return;
            }

            //attach RRSIG to records
            {
                foreach (DnsResourceRecord rrsigRecord in response.Answer)
                {
                    if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                        continue;

                    DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if ((record.Type == rrsig.TypeCovered) && DnsDatagram.EqualsIgnoreCaseAscii(record.Name, rrsigRecord.Name))
                        {
                            DnsResourceRecordInfo recordInfo = GetRecordInfo(record);

                            recordInfo.AddRRSIGRecord(rrsigRecord);

                            if (DnsRRSIGRecordData.IsWildcard(rrsigRecord))
                            {
                                //record is wildcard synthesized
                                //add NSEC from authority if any

                                foreach (DnsResourceRecord authority in response.Authority)
                                {
                                    switch (authority.Type)
                                    {
                                        case DnsResourceRecordType.NSEC:
                                        case DnsResourceRecordType.NSEC3:
                                            recordInfo.AddNSECRecord(authority);
                                            break;
                                    }
                                }
                            }

                            break;
                        }
                    }
                }

                foreach (DnsResourceRecord rrsigRecord in response.Authority)
                {
                    if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                        continue;

                    DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                    foreach (DnsResourceRecord record in response.Authority)
                    {
                        if ((record.Type == rrsig.TypeCovered) && DnsDatagram.EqualsIgnoreCaseAscii(record.Name, rrsigRecord.Name))
                        {
                            GetRecordInfo(record).AddRRSIGRecord(rrsigRecord);
                            break;
                        }
                    }
                }

                foreach (DnsResourceRecord rrsigRecord in response.Additional)
                {
                    if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                        continue;

                    DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                    foreach (DnsResourceRecord record in response.Additional)
                    {
                        if ((record.Type == rrsig.TypeCovered) && DnsDatagram.EqualsIgnoreCaseAscii(record.Name, rrsigRecord.Name))
                        {
                            GetRecordInfo(record).AddRRSIGRecord(rrsigRecord);
                            break;
                        }
                    }
                }
            }

            //combine all records in the response
            List<DnsResourceRecord> cachableRecords = new List<DnsResourceRecord>(response.Answer.Count);

            //get cachable answer records
            foreach (DnsQuestionRecord question in response.Question)
            {
                string qName = question.Name;

                foreach (DnsResourceRecord answer in response.Answer)
                {
                    if (DnsDatagram.EqualsIgnoreCaseAscii(answer.Name, qName))
                    {
                        switch (answer.Type)
                        {
                            case DnsResourceRecordType.CNAME:
                                cachableRecords.Add(answer);

                                qName = (answer.RDATA as DnsCNAMERecordData)!.Domain;
                                break;

                            case DnsResourceRecordType.NS:
                                if ((question.Type == DnsResourceRecordType.NS) || (question.Type == DnsResourceRecordType.ANY))
                                {
                                    DnsResourceRecord nsRecord = answer.CloneAs(DnsResourceRecordType.CHILD_NS);
                                    cachableRecords.Add(nsRecord);

                                    //add glue from additional section
                                    string nsDomain = (nsRecord.RDATA as DnsNSRecordData)!.NameServer;

                                    foreach (DnsResourceRecord additional in response.Additional)
                                    {
                                        switch (additional.DnssecStatus)
                                        {
                                            case DnssecStatus.Disabled:
                                            case DnssecStatus.Secure:
                                            case DnssecStatus.Insecure:
                                            case DnssecStatus.Indeterminate:
                                                break;

                                            default:
                                                continue;
                                        }

                                        if (DnsDatagram.EqualsIgnoreCaseAscii(nsDomain, additional.Name) && IsGlueInBailiwick(additional, answer.Name, zoneCut))
                                        {
                                            switch (additional.Type)
                                            {
                                                case DnsResourceRecordType.A:
                                                    if (!NameServerAddress.IsAllowedNameServerAddress((additional.RDATA as DnsARecordData)!.Address, _allowPrivateGlue))
                                                        continue;

                                                    GetRecordInfo(nsRecord).AddGlueRecord(additional);
                                                    break;

                                                case DnsResourceRecordType.AAAA:
                                                    if (!NameServerAddress.IsAllowedNameServerAddress((additional.RDATA as DnsAAAARecordData)!.Address, _allowPrivateGlue))
                                                        continue;

                                                    GetRecordInfo(nsRecord).AddGlueRecord(additional);
                                                    break;
                                            }
                                        }
                                    }
                                }
                                break;

                            case DnsResourceRecordType.MX:
                                if ((question.Type == DnsResourceRecordType.MX) || (question.Type == DnsResourceRecordType.ANY))
                                {
                                    cachableRecords.Add(answer);

                                    //add glue from additional section
                                    string mxExchange = (answer.RDATA as DnsMXRecordData)!.Exchange;

                                    foreach (DnsResourceRecord additional in response.Additional)
                                    {
                                        switch (additional.DnssecStatus)
                                        {
                                            case DnssecStatus.Disabled:
                                            case DnssecStatus.Secure:
                                            case DnssecStatus.Insecure:
                                                break;

                                            default:
                                                continue;
                                        }

                                        if (DnsDatagram.EqualsIgnoreCaseAscii(mxExchange, additional.Name) && IsGlueInBailiwick(additional, answer.Name, zoneCut))
                                        {
                                            switch (additional.Type)
                                            {
                                                case DnsResourceRecordType.A:
                                                case DnsResourceRecordType.AAAA:
                                                    GetRecordInfo(answer).AddGlueRecord(additional);
                                                    break;
                                            }
                                        }
                                    }
                                }
                                break;

                            case DnsResourceRecordType.SRV:
                                if ((question.Type == DnsResourceRecordType.SRV) || (question.Type == DnsResourceRecordType.ANY))
                                {
                                    cachableRecords.Add(answer);

                                    //add glue from additional section
                                    string srvTarget = (answer.RDATA as DnsSRVRecordData)!.Target;

                                    foreach (DnsResourceRecord additional in response.Additional)
                                    {
                                        switch (additional.DnssecStatus)
                                        {
                                            case DnssecStatus.Disabled:
                                            case DnssecStatus.Secure:
                                            case DnssecStatus.Insecure:
                                                break;

                                            default:
                                                continue;
                                        }

                                        if (DnsDatagram.EqualsIgnoreCaseAscii(srvTarget, additional.Name) && IsGlueInBailiwick(additional, answer.Name, zoneCut))
                                        {
                                            switch (additional.Type)
                                            {
                                                case DnsResourceRecordType.A:
                                                case DnsResourceRecordType.AAAA:
                                                    GetRecordInfo(answer).AddGlueRecord(additional);
                                                    break;
                                            }
                                        }
                                    }
                                }
                                break;

                            case DnsResourceRecordType.SVCB:
                            case DnsResourceRecordType.HTTPS:
                                if ((question.Type == DnsResourceRecordType.SVCB) || (question.Type == DnsResourceRecordType.HTTPS) || (question.Type == DnsResourceRecordType.ANY))
                                {
                                    cachableRecords.Add(answer);

                                    //add glue from additional section
                                    DnsSVCBRecordData svcb = (answer.RDATA as DnsSVCBRecordData)!;
                                    string targetName = svcb.TargetName;

                                    if (svcb.SvcPriority == 0)
                                    {
                                        //Alias mode
                                        if ((targetName.Length == 0) || DnsDatagram.EqualsIgnoreCaseAscii(targetName, answer.Name))
                                            break; //For AliasMode SVCB RRs, a TargetName of "." indicates that the service is not available or does not exist [draft-ietf-dnsop-svcb-https-12]
                                    }
                                    else
                                    {
                                        //Service mode
                                        if (targetName.Length == 0)
                                            targetName = answer.Name; //For ServiceMode SVCB RRs, if TargetName has the value ".", then the owner name of this record MUST be used as the effective TargetName [draft-ietf-dnsop-svcb-https-12]
                                    }

                                    foreach (DnsResourceRecord additional in response.Additional)
                                    {
                                        switch (additional.DnssecStatus)
                                        {
                                            case DnssecStatus.Disabled:
                                            case DnssecStatus.Secure:
                                            case DnssecStatus.Insecure:
                                                break;

                                            default:
                                                continue;
                                        }

                                        if (DnsDatagram.EqualsIgnoreCaseAscii(targetName, additional.Name) && IsGlueInBailiwick(additional, answer.Name, zoneCut))
                                        {
                                            switch (additional.Type)
                                            {
                                                case DnsResourceRecordType.A:
                                                case DnsResourceRecordType.AAAA:
                                                case DnsResourceRecordType.SVCB:
                                                case DnsResourceRecordType.HTTPS:
                                                    GetRecordInfo(answer).AddGlueRecord(additional);
                                                    break;
                                            }
                                        }
                                    }
                                }
                                break;

                            case DnsResourceRecordType.RRSIG:
                                if ((question.Type == DnsResourceRecordType.RRSIG) || (question.Type == DnsResourceRecordType.ANY))
                                    cachableRecords.Add(answer);

                                break;

                            default:
                                if ((question.Type == answer.Type) || (question.Type == DnsResourceRecordType.ANY))
                                    cachableRecords.Add(answer);

                                break;
                        }
                    }
                    else if ((answer.Type == DnsResourceRecordType.DNAME) && DnsDatagram.IsNameUnder(qName, answer.Name))
                    {
                        cachableRecords.Add(answer);
                    }
                }
            }

            //get cachable authority records
            if (response.Authority.Count > 0)
            {
                DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();
                switch (firstAuthority!.Type)
                {
                    case DnsResourceRecordType.SOA:
                        if (response.Answer.Count == 0)
                        {
                            //empty response with authority
                            DnsDatagram negativeResponse = PrepareNegativeCacheResponse(response);
                            DnsResourceRecord negativeSoa = negativeResponse.FindFirstAuthorityRecord();

                            foreach (DnsQuestionRecord question in response.Question)
                            {
                                DnsResourceRecord record = new DnsResourceRecord(question.Name, question.Type, question.Class, Math.Min((negativeSoa.RDATA as DnsSOARecordData).Minimum, negativeSoa.OriginalTtlValue), new DnsSpecialCacheRecordData(DnsSpecialCacheRecordType.NegativeCache, negativeResponse));
                                record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                                InternalCacheRecords(new DnsResourceRecord[] { record }, eDnsClientSubnet, response.Metadata);
                            }
                        }
                        else if (zoneCut is null)
                        {
                            //answer response with authority; received from a forwarder (null zonecut)
                            DnsResourceRecord lastAnswer = response.GetLastAnswerRecord();
                            if ((lastAnswer is not null) && (lastAnswer.Type == DnsResourceRecordType.CNAME))
                            {
                                string cnameDomain = (lastAnswer.RDATA as DnsCNAMERecordData)!.Domain;

                                if (DnsDatagram.EqualsIgnoreCaseAscii(cnameDomain, firstAuthority.Name) || DnsDatagram.EndsWithIgnoreCaseAscii(cnameDomain, "." + firstAuthority.Name))
                                {
                                    DnsDatagram preparedResponse = PrepareNegativeCacheResponse(response);
                                    DnsResourceRecord negativeSoa = preparedResponse.FindFirstAuthorityRecord();

                                    foreach (DnsQuestionRecord question in response.Question)
                                    {
                                        //synthesize cname response to cache
                                        DnsQuestionRecord cnameQuestion = new DnsQuestionRecord(cnameDomain, question.Type, question.Class);
                                        DnsDatagram cnameResponse = preparedResponse.CloneInternal(question: [cnameQuestion]);
                                        cnameResponse = DnsClient.SanitizeResponseAnswerForQName(cnameResponse); //sanitize to keep only the cname question chain

                                        DnsResourceRecord record = new DnsResourceRecord(cnameQuestion.Name, cnameQuestion.Type, cnameQuestion.Class, Math.Min((negativeSoa.RDATA as DnsSOARecordData).Minimum, negativeSoa.OriginalTtlValue), new DnsSpecialCacheRecordData(DnsSpecialCacheRecordType.NegativeCache, cnameResponse));
                                        record.SetExpiry(_minimumRecordTtl, _maximumRecordTtl, _serveStaleTtl, _serveStaleAnswerTtl);

                                        InternalCacheRecords([record], eDnsClientSubnet, response.Metadata);
                                    }
                                }
                            }
                        }

                        break;

                    case DnsResourceRecordType.NS:
                        if (response.Answer.Count == 0)
                        {
                            //response is probably referral response
                            bool isReferralResponse = true;

                            if (zoneCut is null)
                                throw new InvalidOperationException("Zone cut cannot be null for caching referral response.");

                            foreach (DnsQuestionRecord question in response.Question)
                            {
                                foreach (DnsResourceRecord authority in response.Authority)
                                {
                                    if (authority.Type == DnsResourceRecordType.NS)
                                    {
                                        if (DnsDatagram.EqualsIgnoreCaseAscii(authority.Name, zoneCut))
                                        {
                                            //RFC 2308 §5: empty NS answer at the zone cut has no SOA — do not invent a SOA-less NegativeCache
                                            isReferralResponse = false;
                                            break;
                                        }

                                        if ((zoneCut.Length > 0) && !DnsDatagram.EndsWithIgnoreCaseAscii(authority.Name, "." + zoneCut))
                                        {
                                            //empty response with authority name server out of bailiwick; dont cache invalid referral response
                                            isReferralResponse = false;
                                            break;
                                        }
                                    }
                                }
                            }

                            if (isReferralResponse)
                            {
                                //cache and glue suitable NS & DS records

                                //find existing cached NS records for persistent metadata
                                DnsDatagram? cachedResponse = null;

                                NameServerMetadata? GetCachedMetadataFor(string zoneCut, string nsDomain)
                                {
                                    if ((cachedResponse is null) || (cachedResponse.Answer.Count == 0) || !DnsDatagram.EqualsIgnoreCaseAscii(cachedResponse.Answer[0].Name, zoneCut))
                                        cachedResponse = QueryAsync(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zoneCut, DnsResourceRecordType.PARENT_NS, DnsClass.IN)]), true, false, false).Sync();

                                    if (cachedResponse is null)
                                        return null;

                                    foreach (DnsResourceRecord record in cachedResponse.Answer)
                                    {
                                        if (record.Type != DnsResourceRecordType.NS)
                                            continue;

                                        if (!DnsDatagram.EqualsIgnoreCaseAscii(record.Name, zoneCut))
                                            continue;

                                        if (record.RDATA is DnsNSRecordData nsRecord && DnsDatagram.EqualsIgnoreCaseAscii(nsRecord.NameServer, nsDomain))
                                            return nsRecord.Metadata;
                                    }

                                    return null;
                                }

                                foreach (DnsResourceRecord authority in response.Authority)
                                {
                                    switch (authority.Type)
                                    {
                                        case DnsResourceRecordType.NS:
                                            foreach (DnsQuestionRecord question in response.Question)
                                            {
                                                if (DnsDatagram.EqualsIgnoreCaseAscii(question.Name, authority.Name) || DnsDatagram.EndsWithIgnoreCaseAscii(question.Name, "." + authority.Name))
                                                {
                                                    cachableRecords.Add(authority);

                                                    DnsNSRecordData ns = (authority.RDATA as DnsNSRecordData)!;
                                                    string nsDomain = ns.NameServer;

                                                    NameServerMetadata? cachedMetadata = GetCachedMetadataFor(authority.Name, nsDomain);
                                                    if (cachedMetadata is not null)
                                                        ns.SetMetadata(cachedMetadata);

                                                    //add glue from additional section
                                                    foreach (DnsResourceRecord additional in response.Additional)
                                                    {
                                                        //the referring server is only authoritative for its own zone, so glue for a name outside it (unless DNSSEC validated) is not trusted
                                                        if (DnsDatagram.EqualsIgnoreCaseAscii(nsDomain, additional.Name) && IsGlueInBailiwick(additional, authority.Name, zoneCut))
                                                        {
                                                            switch (additional.Type)
                                                            {
                                                                case DnsResourceRecordType.A:
                                                                    if (!NameServerAddress.IsAllowedNameServerAddress((additional.RDATA as DnsARecordData)!.Address, _allowPrivateGlue))
                                                                        continue; //skip loopback/private/special address to avoid resolution loops and SSRF

                                                                    GetRecordInfo(authority).AddGlueRecord(additional);
                                                                    break;

                                                                case DnsResourceRecordType.AAAA:
                                                                    if (!NameServerAddress.IsAllowedNameServerAddress((additional.RDATA as DnsAAAARecordData)!.Address, _allowPrivateGlue))
                                                                        continue; //skip loopback/private/special address to avoid resolution loops and SSRF

                                                                    GetRecordInfo(authority).AddGlueRecord(additional);
                                                                    break;
                                                            }
                                                        }
                                                    }

                                                    break;
                                                }
                                            }
                                            break;

                                        case DnsResourceRecordType.DS:
                                            cachableRecords.Add(authority);
                                            break;

                                        case DnsResourceRecordType.NSEC:
                                        case DnsResourceRecordType.NSEC3:
                                            foreach (DnsResourceRecord record in response.Authority)
                                            {
                                                if (record.Type == DnsResourceRecordType.NS)
                                                {
                                                    GetRecordInfo(record).AddNSECRecord(authority);
                                                    break;
                                                }
                                            }
                                            break;
                                    }
                                }
                            }
                        }

                        break;
                }
            }
            //RFC 2308 §5: empty Answer + empty Authority has no SOA — do not invent a negative TTL

            if (cachableRecords.Count > 0)
                InternalCacheRecords(cachableRecords, eDnsClientSubnet, response.Metadata);
        }

        public virtual int RemoveExpiredRecords()
        {
            return RemoveExpiredEntries();
        }

        public virtual void Flush()
        {
            _cache.Clear();
        }

        #endregion

        #region properties

        // Maximum number of cache entries (owner name + class, plus one per ECS scope) held by this cache. 0 means unlimited.
        // Expired entries are removed first; if still full, ECS-scoped entries and then arbitrary entries are evicted. Root hints are never evicted.
        public int MaxEntries
        {
            get { return _maxEntries; }
            set
            {
                if (value < 0)
                    throw new ArgumentOutOfRangeException(nameof(MaxEntries), "Valid range is 0 (unlimited) and above.");

                _maxEntries = value;
            }
        }

        // When false (default), name server glue pointing at loopback, private, link-local, metadata, or other special-use addresses is not cached.
        public bool AllowPrivateGlue
        {
            get { return _allowPrivateGlue; }
            set { _allowPrivateGlue = value; }
        }

        internal int EntryCount
        { get { return _cache.Count; } }

        public uint FailureRecordTtl
        {
            get { return _failureRecordTtl; }
            set
            {
                if ((value < FAILURE_RECORD_TTL_MIN) || (value > FAILURE_RECORD_TTL_MAX))
                    throw new ArgumentOutOfRangeException(nameof(FailureRecordTtl), $"Valid range is from {FAILURE_RECORD_TTL_MIN} to {FAILURE_RECORD_TTL_MAX} seconds.");

                _failureRecordTtl = value;
            }
        }

        public uint NegativeRecordTtl
        {
            get { return _negativeRecordTtl; }
            set { _negativeRecordTtl = value; }
        }

        public uint MinimumRecordTtl
        {
            get { return _minimumRecordTtl; }
            set { _minimumRecordTtl = value; }
        }

        public uint MaximumRecordTtl
        {
            get { return _maximumRecordTtl; }
            set { _maximumRecordTtl = value; }
        }

        public uint ServeStaleTtl
        {
            get { return _serveStaleTtl; }
            set
            {
                if (value > SERVE_STALE_TTL_MAX)
                    throw new ArgumentOutOfRangeException(nameof(ServeStaleTtl), "Serve stale TTL cannot be higher than 7 days. Recommended value is between 1-3 days.");

                _serveStaleTtl = value;
            }
        }

        public uint ServeStaleAnswerTtl
        {
            get { return _serveStaleAnswerTtl; }
            set
            {
                if (value > SERVE_STALE_ANSWER_TTL_MAX)
                    throw new ArgumentOutOfRangeException(nameof(ServeStaleAnswerTtl), "Serve stale answer TTL cannot be higher than 5 minutes. Recommended value is 30 seconds.");

                _serveStaleAnswerTtl = value;
            }
        }

        #endregion

        public enum DnsSpecialCacheRecordType : byte
        {
            Unknown = 0,
            NegativeCache = 1,
            FailureCache = 2,
            BadCache = 3,
            BlockedCache = 4
        }

        public class DnsSpecialCacheRecordData : DnsResourceRecordData
        {
            #region variables

            readonly DnsSpecialCacheRecordType _type;
            readonly DnsResponseCode _rcode;
            readonly IReadOnlyList<DnsResourceRecord> _answer;
            readonly IReadOnlyList<DnsResourceRecord> _authority;
            readonly IReadOnlyList<DnsResourceRecord> _additional;

            readonly List<EDnsOption> _ednsOptions;

            readonly IReadOnlyList<DnsResourceRecord> _noDnssecAnswer;
            readonly IReadOnlyList<DnsResourceRecord> _noDnssecAuthority;

            #endregion

            #region constructor

            public DnsSpecialCacheRecordData(DnsSpecialCacheRecordType type, DnsDatagram response)
                : this(type, response.RCODE, response.Question, response.Answer, response.Authority, response.Additional, response.EDNS, response.DnsClientExtendedErrors)
            { }

            public DnsSpecialCacheRecordData(DnsSpecialCacheRecordType type, DnsResponseCode rcode, IReadOnlyList<DnsQuestionRecord> question, IReadOnlyList<DnsResourceRecord> answer, IReadOnlyList<DnsResourceRecord> authority, IReadOnlyList<DnsResourceRecord> additional, DnsDatagramEdns? edns, IReadOnlyList<EDnsExtendedDnsErrorOptionData> dnsClientExtendedErrors)
            {
                _type = type;
                _rcode = rcode;
                _answer = answer;
                _authority = authority;
                _additional = additional;

                //prepare EDNS options
                {
                    List<EDnsOption> ednsOptions = new List<EDnsOption>();

                    //copy extended dns errors from response
                    if (edns is not null)
                    {
                        foreach (EDnsOption option in edns.Options)
                        {
                            if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                                ednsOptions.Add(option);
                        }
                    }

                    //copy extended dns errors generated by dns client
                    foreach (EDnsExtendedDnsErrorOptionData dnsError in dnsClientExtendedErrors)
                    {
                        EDnsOption ednsOption = new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, dnsError);

                        if (!ednsOptions.Contains(ednsOption))
                            ednsOptions.Add(ednsOption);
                    }

                    //add additional extended dns error
                    switch (rcode)
                    {
                        case DnsResponseCode.NoError:
                        case DnsResponseCode.NxDomain:
                        case DnsResponseCode.YXDomain:
                            break;

                        default:
                            ednsOptions.Add(new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.CachedError, question.Count > 0 ? question[0].ToString() : null)));
                            break;
                    }

                    _ednsOptions = ednsOptions;
                }

                //get answer and authority section with no dnssec records
                _noDnssecAnswer = FilterDnssecAnswerRecords(_answer);
                _noDnssecAuthority = FilterDnssecAuthorityRecords(_authority);

                //remove OPT additional
                if ((_additional.Count == 1) && (_additional[0].Type == DnsResourceRecordType.OPT))
                {
                    _additional = Array.Empty<DnsResourceRecord>();
                }
                else if (_additional.Count > 0)
                {
                    bool foundOpt = false;

                    foreach (DnsResourceRecord record in _additional)
                    {
                        if (record.Type == DnsResourceRecordType.OPT)
                        {
                            foundOpt = true;
                            break;
                        }
                    }

                    if (foundOpt)
                    {
                        List<DnsResourceRecord> newAdditional = new List<DnsResourceRecord>(_additional.Count - 1);

                        foreach (DnsResourceRecord record2 in _additional)
                        {
                            if (record2.Type == DnsResourceRecordType.OPT)
                                continue;

                            newAdditional.Add(record2);
                        }

                        _additional = newAdditional;
                    }
                }
            }

            private DnsSpecialCacheRecordData(DnsSpecialCacheRecordType type, DnsResponseCode rcode, IReadOnlyList<DnsResourceRecord> answer, IReadOnlyList<DnsResourceRecord> authority, IReadOnlyList<DnsResourceRecord> additional, List<EDnsOption> ednsOptions)
            {
                _type = type;
                _rcode = rcode;
                _answer = answer;
                _authority = authority;
                _additional = additional;
                _ednsOptions = ednsOptions;

                //get answer and authority section with no dnssec records
                _noDnssecAnswer = FilterDnssecAnswerRecords(_answer);
                _noDnssecAuthority = FilterDnssecAuthorityRecords(_authority);
            }

            #endregion

            #region static

            public static DnsSpecialCacheRecordData ReadCacheRecordFrom(BinaryReader bR, Action<DnsResourceRecord> readTagInfo)
            {
                byte version = bR.ReadByte();
                switch (version)
                {
                    case 1:
                    case 2:
                        DnsSpecialCacheRecordType type = (DnsSpecialCacheRecordType)bR.ReadByte();
                        DnsResponseCode rcode = (DnsResponseCode)bR.ReadUInt16();
                        IReadOnlyList<DnsResourceRecord> answer = ReadCacheRecordsFrom(bR, readTagInfo);
                        IReadOnlyList<DnsResourceRecord> authority = ReadCacheRecordsFrom(bR, readTagInfo);
                        IReadOnlyList<DnsResourceRecord> additional = ReadCacheRecordsFrom(bR, readTagInfo);

                        List<EDnsOption> ednsOptions;
                        {
                            int count = bR.ReadByte();
                            ednsOptions = new List<EDnsOption>(count);

                            for (int i = 0; i < count; i++)
                                ednsOptions.Add(new EDnsOption(bR.BaseStream));
                        }

                        if (version == 1)
                            _ = ReadCacheRecordsFrom(bR, readTagInfo); //read obsolete field

                        return new DnsSpecialCacheRecordData(type, rcode, answer, authority, additional, ednsOptions);

                    default:
                        throw new InvalidDataException("DnsCache.DnsSpecialCacheRecordData format version not supported.");
                }
            }

            public static IReadOnlyList<DnsResourceRecord> FilterDnssecAnswerRecords(IReadOnlyList<DnsResourceRecord> records)
            {
                foreach (DnsResourceRecord record1 in records)
                {
                    switch (record1.Type)
                    {
                        case DnsResourceRecordType.RRSIG:
                            List<DnsResourceRecord> noDnssecRecords = new List<DnsResourceRecord>();

                            foreach (DnsResourceRecord record2 in records)
                            {
                                switch (record2.Type)
                                {
                                    case DnsResourceRecordType.RRSIG:
                                        break;

                                    default:
                                        noDnssecRecords.Add(record2);
                                        break;
                                }
                            }

                            return noDnssecRecords;
                    }
                }

                return records;
            }

            public static IReadOnlyList<DnsResourceRecord> FilterDnssecAuthorityRecords(IReadOnlyList<DnsResourceRecord> records)
            {
                foreach (DnsResourceRecord record1 in records)
                {
                    switch (record1.Type)
                    {
                        case DnsResourceRecordType.DS:
                        case DnsResourceRecordType.RRSIG:
                        case DnsResourceRecordType.NSEC:
                        case DnsResourceRecordType.NSEC3:
                            List<DnsResourceRecord> noDnssecRecords = new List<DnsResourceRecord>();

                            foreach (DnsResourceRecord record2 in records)
                            {
                                switch (record2.Type)
                                {
                                    case DnsResourceRecordType.DS:
                                    case DnsResourceRecordType.RRSIG:
                                    case DnsResourceRecordType.NSEC:
                                    case DnsResourceRecordType.NSEC3:
                                        break;

                                    default:
                                        noDnssecRecords.Add(record2);
                                        break;
                                }
                            }

                            return noDnssecRecords;
                    }
                }

                return records;
            }

            #endregion

            #region protected

            protected override void ReadRecordData(Stream s)
            {
                throw new InvalidOperationException();
            }

            protected override void WriteRecordData(Stream s, List<DnsDomainOffset>? domainEntries, bool canonicalForm)
            {
                throw new InvalidOperationException();
            }

            #endregion

            #region private

            private static DnsResourceRecord[] ReadCacheRecordsFrom(BinaryReader bR, Action<DnsResourceRecord> readTagInfo)
            {
                int count = bR.ReadByte();
                if (count == 0)
                    return Array.Empty<DnsResourceRecord>();

                DnsResourceRecord[] records = new DnsResourceRecord[count];

                for (int i = 0; i < count; i++)
                    records[i] = DnsResourceRecord.ReadCacheRecordFrom(bR, readTagInfo);

                return records;
            }

            private static void WriteCacheRecordsTo(IReadOnlyList<DnsResourceRecord> records, BinaryWriter bW, Action writeTagInfo)
            {
                if (records is null)
                {
                    bW.Write((byte)0);
                }
                else
                {
                    // Cache format stores the count in one byte (same limit as EDNS options below).
                    int count = records.Count;
                    if (count > byte.MaxValue)
                        count = byte.MaxValue;

                    bW.Write((byte)count);

                    for (int i = 0; i < count; i++)
                        records[i].WriteCacheRecordTo(bW, writeTagInfo);
                }
            }

            #endregion

            #region internal

            internal override string ToZoneFileEntry(string? originDomain = null)
            {
                throw new InvalidOperationException();
            }

            #endregion

            #region public

            public void WriteCacheRecordTo(BinaryWriter bW, Action writeTagInfo)
            {
                bW.Write((byte)2); //version

                bW.Write((byte)_type);
                bW.Write((ushort)_rcode);
                WriteCacheRecordsTo(_answer, bW, writeTagInfo);
                WriteCacheRecordsTo(_authority, bW, writeTagInfo);
                WriteCacheRecordsTo(_additional, bW, writeTagInfo);

                if (_ednsOptions is null)
                {
                    bW.Write((byte)0);
                }
                else
                {
                    int count = _ednsOptions.Count;
                    if (count > byte.MaxValue)
                        count = byte.MaxValue; //limit edns options to 255

                    bW.Write((byte)count);

                    for (int i = 0; i < count; i++)
                        _ednsOptions[i].WriteTo(bW.BaseStream);
                }
            }

            public void CopyExtendedDnsErrorsFrom(DnsSpecialCacheRecordData other)
            {
                foreach (EDnsOption option in other._ednsOptions)
                {
                    if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                    {
                        if (!_ednsOptions.Contains(option))
                            _ednsOptions.Add(option);
                    }
                }
            }

            public override bool Equals(object? obj)
            {
                if (obj is null)
                    return false;

                if (ReferenceEquals(this, obj))
                    return true;

                if (obj is DnsSpecialCacheRecordData other)
                {
                    if (_type != other._type)
                        return false;

                    if (_rcode != other._rcode)
                        return false;

                    if (!_answer.Equals(other._answer))
                        return false;

                    if (!_authority.Equals(other._authority))
                        return false;

                    if (!_additional.Equals(other._additional))
                        return false;

                    return true;
                }

                return false;
            }

            public override int GetHashCode()
            {
                return HashCode.Combine(_type, _rcode, _answer.GetArrayHashCode(), _authority.GetArrayHashCode(), _additional.GetArrayHashCode());
            }

            public override string ToString()
            {
                string value = _type.ToString() + ": " + _rcode.ToString();

                if (_ednsOptions is not null)
                {
                    string? extendedErrors = null;

                    foreach (EDnsOption option in _ednsOptions)
                    {
                        if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                        {
                            EDnsExtendedDnsErrorOptionData dnsError = (option.Data as EDnsExtendedDnsErrorOptionData)!;
                            if (dnsError.InfoCode == EDnsExtendedDnsErrorCode.CachedError)
                                continue;

                            if (extendedErrors is null)
                                extendedErrors = dnsError.InfoCode.ToString() + (string.IsNullOrEmpty(dnsError.ExtraText) ? "" : ": " + dnsError.ExtraText);
                            else
                                extendedErrors += ", " + dnsError.InfoCode.ToString() + (string.IsNullOrEmpty(dnsError.ExtraText) ? "" : ": " + dnsError.ExtraText);
                        }
                    }

                    if (extendedErrors is not null)
                        value += "; " + extendedErrors;
                }

                if (_authority is not null)
                {
                    string? authority = null;

                    foreach (DnsResourceRecord record in _authority)
                    {
                        if (authority is null)
                            authority = record.ToString();
                        else
                            authority += ", " + record.ToString();
                    }

                    if (authority is not null)
                        value += "; " + authority;
                }

                return value;
            }

            public override void SerializeTo(Utf8JsonWriter jsonWriter)
            {
                throw new InvalidOperationException();
            }

            #endregion

            #region properties

            public DnsSpecialCacheRecordType Type
            { get { return _type; } }

            public bool IsFailureOrBadCache
            {
                get
                {
                    switch (_type)
                    {
                        case DnsSpecialCacheRecordType.FailureCache:
                        case DnsSpecialCacheRecordType.BadCache:
                            return true;

                        default:
                            return false;
                    }
                }
            }

            public DnsResponseCode RCODE
            {
                get
                {
                    switch (_type)
                    {
                        case DnsSpecialCacheRecordType.FailureCache:
                        case DnsSpecialCacheRecordType.BadCache:
                            return DnsResponseCode.ServerFailure;

                        default:
                            switch (_rcode)
                            {
                                case DnsResponseCode.NoError:
                                case DnsResponseCode.NxDomain:
                                case DnsResponseCode.YXDomain:
                                    return _rcode;

                                default:
                                    return DnsResponseCode.ServerFailure;
                            }
                    }
                }
            }

            public DnsResponseCode OriginalRCODE
            { get { return _rcode; } }

            public IReadOnlyList<DnsResourceRecord> OriginalAnswer
            { get { return _answer; } }

            public IReadOnlyList<DnsResourceRecord> OriginalNoDnssecAnswer
            { get { return _noDnssecAnswer; } }

            public IReadOnlyList<DnsResourceRecord> Answer
            {
                get
                {
                    if (_type == DnsSpecialCacheRecordType.BlockedCache)
                        return _answer;

                    return [];
                }
            }

            public IReadOnlyList<DnsResourceRecord> NoDnssecAnswer
            {
                get
                {
                    if (_type == DnsSpecialCacheRecordType.BlockedCache)
                        return _noDnssecAnswer;

                    return [];
                }
            }

            public IReadOnlyList<DnsResourceRecord> OriginalAuthority
            { get { return _authority; } }

            public IReadOnlyList<DnsResourceRecord> OriginalNoDnssecAuthority
            { get { return _noDnssecAuthority; } }

            public IReadOnlyList<DnsResourceRecord> Authority
            {
                get
                {
                    if (_type == DnsSpecialCacheRecordType.BadCache)
                        return [];

                    return _authority;
                }
            }

            public IReadOnlyList<DnsResourceRecord> NoDnssecAuthority
            {
                get
                {
                    if (_type == DnsSpecialCacheRecordType.BadCache)
                        return [];

                    return _noDnssecAuthority;
                }
            }

            public IReadOnlyList<DnsResourceRecord> OriginalAdditional
            { get { return _additional; } }

            public IReadOnlyList<EDnsOption> EDnsOptions
            { get { return _ednsOptions; } }

            public override int UncompressedLength
            { get { throw new InvalidOperationException(); } }

            #endregion
        }

        class DnsCacheEntry
        {
            #region variables

            readonly ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> _entries;

            #endregion

            #region constructor

            public DnsCacheEntry(int capacity)
            {
                _entries = new ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(1, capacity);
            }

            #endregion

            #region static

            public static DnsCacheEntry GetRootCacheEntry()
            {
                List<DnsResourceRecord> rrset = new List<DnsResourceRecord>(13);

                foreach (NameServerAddress ipv4Hint in DnsClient.IPv4RootHints)
                {
                    string nsDomain = ipv4Hint.Host;

                    DnsResourceRecord nsRecord = new DnsResourceRecord("", DnsResourceRecordType.NS, DnsClass.IN, 518400, new DnsNSRecordData(nsDomain));
                    DnsResourceRecordInfo nsRecordInfo = GetRecordInfo(nsRecord);

                    DnsResourceRecord ipv4Glue = new DnsResourceRecord(nsDomain, DnsResourceRecordType.A, DnsClass.IN, 518400, new DnsARecordData(ipv4Hint.IPEndPoint!.Address));
                    nsRecordInfo.AddGlueRecord(ipv4Glue);

                    foreach (NameServerAddress ipv6Hint in DnsClient.IPv6RootHints)
                    {
                        if (DnsDatagram.EqualsIgnoreCaseAscii(ipv6Hint.Host, nsDomain))
                        {
                            DnsResourceRecord ipv6Glue = new DnsResourceRecord(nsDomain, DnsResourceRecordType.AAAA, DnsClass.IN, 518400, new DnsAAAARecordData(ipv6Hint.IPEndPoint!.Address));
                            nsRecordInfo.AddGlueRecord(ipv6Glue);
                            break;
                        }
                    }

                    rrset.Add(nsRecord);
                }

                DnsCacheEntry entry = new DnsCacheEntry(1);
                entry._entries[DnsResourceRecordType.NS] = rrset;

                return entry;
            }

            #endregion

            #region private

            private static IReadOnlyList<DnsResourceRecord> ValidateRRSet(IReadOnlyList<DnsResourceRecord> records, bool skipSpecialCacheRecord)
            {
                foreach (DnsResourceRecord record in records)
                {
                    if (record.IsStale)
                        return []; //RR Set is stale

                    if (skipSpecialCacheRecord && (record.RDATA is DnsSpecialCacheRecordData))
                        return []; //RR Set is special cache record
                }

                if (records.Count > 1)
                {
                    switch (records[0].Type)
                    {
                        case DnsResourceRecordType.A:
                        case DnsResourceRecordType.AAAA:
                            List<DnsResourceRecord> newRecords = new List<DnsResourceRecord>(records);
                            newRecords.Shuffle(); //shuffle records to allow load balancing
                            return newRecords;
                    }
                }

                return records;
            }

            #endregion

            #region public

            public void SetRecords(IReadOnlyList<DnsResourceRecord> records)
            {
                if (records.Count == 0)
                    return;

                DnsResourceRecord firstRecord = records[0];
                DnsResourceRecordType type = firstRecord.Type;

                if (firstRecord.RDATA is DnsSpecialCacheRecordData splRecord)
                {
                    if (splRecord.IsFailureOrBadCache)
                    {
                        //call trying to cache failure record
                        if (_entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord>? existingRecords) && (existingRecords.Count > 0) && !DnsResourceRecord.IsRRSetStale(existingRecords))
                        {
                            if ((existingRecords[0].RDATA is not DnsSpecialCacheRecordData existingSplRecord) || !existingSplRecord.IsFailureOrBadCache)
                                return; //skip to avoid overwriting a useful record with a failure record

                            //copy extended errors from existing spl record
                            splRecord.CopyExtendedDnsErrorsFrom(existingSplRecord);
                        }
                    }

                    if (type == DnsResourceRecordType.NS)
                    {
                        //remove expired CHILD_NS entry only when parent side NS record being cached is a special cache record
                        if (_entries.TryGetValue(DnsResourceRecordType.CHILD_NS, out IReadOnlyList<DnsResourceRecord>? existingChildNSRecords))
                        {
                            if ((existingChildNSRecords.Count > 0) && (existingChildNSRecords[0].RDATA is DnsNSRecordData) && existingChildNSRecords[0].IsStale)
                            {
                                //delete CHILD_NS entry only when it contains expired records and not special cache records
                                _entries.TryRemove(DnsResourceRecordType.CHILD_NS, out _);
                            }
                        }
                    }
                }
                else if (type == DnsResourceRecordType.CHILD_NS)
                {
                    //convert back RRSet to correct type
                    DnsResourceRecord[] newRecords = new DnsResourceRecord[records.Count];

                    for (int i = 0; i < records.Count; i++)
                    {
                        DnsResourceRecord record = records[i];

                        if (record.Type == DnsResourceRecordType.CHILD_NS)
                            record = record.CloneAs(DnsResourceRecordType.NS);

                        newRecords[i] = record;
                    }

                    records = newRecords;
                }

                _entries[type] = records;
            }

            public IReadOnlyList<DnsResourceRecord> QueryRecords(DnsResourceRecordType type, bool skipSpecialCacheRecord)
            {
                switch (type)
                {
                    case DnsResourceRecordType.DS:
                        {
                            //since some zones have CNAME at apex!
                            if (_entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord>? existingRecords))
                                return ValidateRRSet(existingRecords, skipSpecialCacheRecord);

                            return [];
                        }

                    case DnsResourceRecordType.ANY:
                        List<DnsResourceRecord> anyRecords = new List<DnsResourceRecord>();

                        foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in _entries)
                        {
                            switch (entry.Key)
                            {
                                case DnsResourceRecordType.DS:
                                case DnsResourceRecordType.NS: //parent side NS
                                    continue;
                            }

                            anyRecords.AddRange(ValidateRRSet(entry.Value, true));
                        }

                        return anyRecords;

                    default:
                        {
                            switch (type)
                            {
                                case DnsResourceRecordType.NS: //normal NS query
                                    type = DnsResourceRecordType.CHILD_NS; //answer with child NS
                                    break;

                                case DnsResourceRecordType.PARENT_NS: //explicit parent side NS query
                                    type = DnsResourceRecordType.NS; //answer with parent NS
                                    break;
                            }

                            IReadOnlyList<DnsResourceRecord> records = [];

                            if (_entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord>? existingRecords))
                            {
                                IReadOnlyList<DnsResourceRecord> rrset = ValidateRRSet(existingRecords, skipSpecialCacheRecord);
                                if (rrset.Count > 0)
                                {
                                    if (rrset[0].RDATA is DnsSpecialCacheRecordData splRecord && (splRecord.Type == DnsSpecialCacheRecordType.FailureCache))
                                        records = rrset; //hold failure rrset so that CNAME can be checked before answering since any resolution failure gets stored as a Failure Cache entry
                                    else
                                        return rrset;
                                }
                            }

                            if (!skipSpecialCacheRecord && (type == DnsResourceRecordType.CHILD_NS))
                            {
                                //child NS does not exist so check for parent side NS if that too does not exist
                                if (_entries.TryGetValue(DnsResourceRecordType.NS, out IReadOnlyList<DnsResourceRecord>? existingParentNSRecords))
                                {
                                    if ((existingParentNSRecords.Count > 0) && (existingParentNSRecords[0].RDATA is DnsSpecialCacheRecordData))
                                        return ValidateRRSet(existingParentNSRecords, false); //parent side NS record does not exist so use this to answer for child NS queries
                                }
                            }

                            if ((type != DnsResourceRecordType.CNAME) && _entries.TryGetValue(DnsResourceRecordType.CNAME, out IReadOnlyList<DnsResourceRecord>? existingCNAMERecords))
                            {
                                IReadOnlyList<DnsResourceRecord> rrset = ValidateRRSet(existingCNAMERecords, skipSpecialCacheRecord);
                                if (rrset.Count > 0)
                                {
                                    if (rrset[0].RDATA is DnsCNAMERecordData) //ensure that the rrset has CNAME record since the query is not for CNAME and thus cannot return Negative/Failure Cache entry
                                        return rrset;
                                }
                            }

                            return records;
                        }
                }
            }

            public int RemoveExpiredRecords()
            {
                int removedEntries = 0;

                foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in _entries)
                {
                    if (DnsResourceRecord.IsRRSetStale(entry.Value))
                    {
                        if (_entries.TryRemove(entry.Key, out _)) //RR Set is expired; remove entry
                            removedEntries++;
                    }
                }

                return removedEntries;
            }

            #endregion

            #region properties

            public bool IsEmpty
            { get { return _entries.IsEmpty; } }

            #endregion
        }

        protected class DnsResourceRecordInfo
        {
            #region variables

            List<DnsResourceRecord>? _glueRecords;
            List<DnsResourceRecord>? _rrsigRecords;
            List<DnsResourceRecord>? _nsecRecords;

            #endregion

            #region internal

            internal void AddGlueRecord(DnsResourceRecord glueRecord)
            {
                if (_glueRecords is null)
                    _glueRecords = new List<DnsResourceRecord>(2);
                else if (_glueRecords.Contains(glueRecord))
                    return;

                _glueRecords.Add(glueRecord);
            }

            internal void AddRRSIGRecord(DnsResourceRecord rrsigRecord)
            {
                if (_rrsigRecords is null)
                    _rrsigRecords = new List<DnsResourceRecord>(1);
                else if (_rrsigRecords.Contains(rrsigRecord))
                    return;

                _rrsigRecords.Add(rrsigRecord);
            }

            internal void AddNSECRecord(DnsResourceRecord nsecRecord)
            {
                if (_nsecRecords is null)
                    _nsecRecords = new List<DnsResourceRecord>(2);
                else if (_nsecRecords.Contains(nsecRecord))
                    return;

                _nsecRecords.Add(nsecRecord);
            }

            #endregion

            #region properties

            public IReadOnlyList<DnsResourceRecord>? GlueRecords
            { get { return _glueRecords; } }

            public IReadOnlyList<DnsResourceRecord>? RRSIGRecords
            { get { return _rrsigRecords; } }

            public IReadOnlyList<DnsResourceRecord>? NSECRecords
            { get { return _nsecRecords; } }

            #endregion
        }
    }
}
