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
using System.Diagnostics;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.Net.Dns
{
    /// <summary>
    /// Resource limits applied to a single client-side zone transfer (AXFR/IXFR) response stream.
    /// </summary>
    public sealed class DnsZoneTransferLimits
    {
        public const int DefaultMaxMessages = 100_000;
        public const long DefaultMaxBytes = 256L * 1024 * 1024;
        public const int DefaultMaxEmptyMessages = 1_000;
        public static readonly TimeSpan DefaultMaxDuration = TimeSpan.FromMinutes(30);

        public static DnsZoneTransferLimits Default { get; } = new DnsZoneTransferLimits();

        public int MaxMessages { get; init; } = DefaultMaxMessages;

        public long MaxBytes { get; init; } = DefaultMaxBytes;

        public int MaxEmptyMessages { get; init; } = DefaultMaxEmptyMessages;

        public TimeSpan MaxDuration { get; init; } = DefaultMaxDuration;
    }

    /// <summary>
    /// Tracks a zone transfer response stream incrementally. Each message is processed once, so
    /// deciding whether the transfer is complete is O(1) per message instead of re-walking the chain,
    /// and the total number of messages, bytes, empty messages, and elapsed time are bounded.
    /// </summary>
    public sealed class DnsZoneTransferTracker
    {
        #region variables

        readonly DnsDatagram _request;
        readonly DnsZoneTransferLimits _limits;
        readonly Stopwatch _stopwatch;

        DnsDatagram? _first;
        DnsDatagram? _lastNonEmpty;
        DnsSOARecordData? _openingSoa;
        int _messageCount;
        int _emptyCount;
        long _byteCount;
        int _openingSerialSoaCount;
        int _otherSerialSoaCount;

        #endregion

        #region constructor

        public DnsZoneTransferTracker(DnsDatagram request, DnsZoneTransferLimits? limits = null)
        {
            ArgumentNullException.ThrowIfNull(request);

            _request = request;
            _limits = limits ?? DnsZoneTransferLimits.Default;
            _stopwatch = Stopwatch.StartNew();
        }

        #endregion

        #region public

        /// <summary>
        /// Records the next response message and returns <c>true</c> when it completes the transfer.
        /// Throws <see cref="DnsClientException"/> when a limit is exceeded.
        /// </summary>
        public bool Add(DnsDatagram response)
        {
            ArgumentNullException.ThrowIfNull(response);

            if (!_request.IsZoneTransfer)
                return true;

            if (response.ParsingException is not null)
                throw new DnsClientException("Zone transfer message failed to parse.", response.ParsingException);

            _messageCount++;
            if (_messageCount > _limits.MaxMessages)
                throw new DnsClientException("Zone transfer exceeded the maximum allowed number of messages.");

            _byteCount += response.WireSize;
            if (_byteCount > _limits.MaxBytes)
                throw new DnsClientException("Zone transfer exceeded the maximum allowed size.");

            if (_stopwatch.Elapsed > _limits.MaxDuration)
                throw new DnsClientZoneTransferAbandonedException("Zone transfer exceeded the maximum allowed duration.");

            bool isFirst = _first is null;

            //error RCODE (REFUSED/NOTAUTH/FORMERR/…) is a terminal failure — do not wait for SOA framing
            if (response.RCODE != DnsResponseCode.NoError)
            {
                //first-message errors complete so callers can read RCODE; mid-stream errors must not look like a successful chain
                if (!isFirst)
                    throw new DnsClientException("Zone transfer failed with RCODE=" + response.RCODE.ToString() + " after the opening message.");

                _first = response;
                return true;
            }

            if (isFirst)
            {
                //RFC 5936: the first NoError message must begin with the zone SOA; otherwise fail fast
                if ((response.Answer.Count == 0) || (response.Answer[0].RDATA is not DnsSOARecordData firstSoa))
                    throw new DnsClientException("Zone transfer first message did not begin with the zone SOA.");

                _first = response;
                _openingSoa = firstSoa;
            }

            if (response.Answer.Count == 0)
            {
                _emptyCount++;
                if (_emptyCount > _limits.MaxEmptyMessages)
                    throw new DnsClientException("Zone transfer exceeded the maximum allowed number of empty messages.");
            }
            else
            {
                _lastNonEmpty = response;
            }

            if (_openingSoa is not null)
            {
                foreach (DnsResourceRecord record in response.Answer)
                {
                    if (record.RDATA is not DnsSOARecordData soa)
                        continue;

                    if (soa.Serial == _openingSoa.Serial)
                        _openingSerialSoaCount++;
                    else
                        _otherSerialSoaCount++;
                }
            }

            return IsComplete();
        }

        #endregion

        #region private

        bool IsComplete()
        {
            // An empty answer does not end AXFR or IXFR; evaluate the last message that carries records.
            DnsDatagram? last = _lastNonEmpty;
            if (last is null)
                return false;

            // A single SOA is "not modified" only when it is the entire first message.
            if (
                    ReferenceEquals(_first, last) &&
                    (_request.Question[0].Type == DnsResourceRecordType.IXFR) && (last.Answer.Count == 1) && (last.Answer[0].RDATA is DnsSOARecordData serverSoa) &&
                    (_request.Authority.Count > 0) && (_request.Authority[0].RDATA is DnsSOARecordData clientSoa) &&
                    (!clientSoa.IsZoneUpdateAvailable(serverSoa))
                )
            {
                return true; //IXFR not modified
            }

            if (_openingSoa is null)
                return false;

            DnsResourceRecord lastRecord = last.Answer[last.Answer.Count - 1];
            if (lastRecord.Type != DnsResourceRecordType.SOA)
                return false;

            if (lastRecord.RDATA is not DnsSOARecordData lastSoa)
                return false;

            // The closing SOA serial must match the opening SOA. Difference SOAs use an older serial.
            if (lastSoa.Serial != _openingSoa.Serial)
                return false;

            if (_request.Question[0].Type == DnsResourceRecordType.AXFR)
                return _openingSerialSoaCount >= 2;

            // IXFR incremental form closes on the third copy of the current serial.
            // AXFR-style IXFR has only that serial and closes on the second copy.
            if (_otherSerialSoaCount == 0)
                return _openingSerialSoaCount >= 2;

            return _openingSerialSoaCount >= 3;
        }

        #endregion

        #region properties

        public int MessageCount
        { get { return _messageCount; } }

        public long ByteCount
        { get { return _byteCount; } }

        #endregion
    }
}
