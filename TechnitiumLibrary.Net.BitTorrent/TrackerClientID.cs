/*
Technitium Library
Copyright (C) 2024  Shreyas Zare (shreyas@technitium.com)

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
using System.Security.Cryptography;
using System.Text;

namespace TechnitiumLibrary.Net.BitTorrent
{
    public class TrackerClientID
    {
        #region variables

        byte[] _peerID;
        byte[] _clientKey;

        string _httpUserAgent;
        string _httpAcceptEncoding;

        int _numWant;
        bool _compact;
        bool _noPeerID;

        #endregion

        #region constructor

        public TrackerClientID(byte[] peerID, byte[] clientKey, string httpUserAgent, string httpAcceptEncoding, int numWant, bool compact, bool noPeerID)
        {
            ArgumentNullException.ThrowIfNull(peerID);
            ArgumentNullException.ThrowIfNull(clientKey);

            if (peerID.Length != PeerIDLength)
                throw new ArgumentException("Peer ID must be " + PeerIDLength + " bytes.", nameof(peerID));

            if (clientKey.Length != ClientKeyLength)
                throw new ArgumentException("Client key must be " + ClientKeyLength + " bytes.", nameof(clientKey));

            _peerID = (byte[])peerID.Clone();
            _clientKey = (byte[])clientKey.Clone();

            _httpUserAgent = httpUserAgent;
            _httpAcceptEncoding = httpAcceptEncoding;

            _numWant = ClampNumWant(numWant);
            _compact = compact;
            _noPeerID = noPeerID;
        }

        public TrackerClientID(Stream s)
        {
            ReadFrom(new BinaryReader(s));
        }

        #endregion

        #region private

        // BinaryReader.ReadBytes returns fewer bytes than requested at end of stream, which would leave a short peer id or client key that later
        // overflows or under-fills the announce request; read the exact length or fail.
        private static byte[] ReadExactly(BinaryReader bR, int count)
        {
            byte[] buffer = new byte[count];
            bR.BaseStream.ReadExactly(buffer);
            return buffer;
        }

        private void ReadFrom(BinaryReader bR)
        {
            if (Encoding.ASCII.GetString(ReadExactly(bR, 2)) != "ID")
                throw new InvalidDataException("Invalid TrackerClientID data format.");

            switch (bR.ReadByte())
            {
                case 1:
                    _peerID = ReadExactly(bR, PeerIDLength);
                    _clientKey = ReadExactly(bR, ClientKeyLength);

                    _httpUserAgent = bR.ReadString();
                    _httpAcceptEncoding = bR.ReadString();

                    _numWant = ClampNumWant(bR.ReadInt32());
                    _compact = bR.ReadBoolean();
                    _noPeerID = bR.ReadBoolean();
                    break;

                default:
                    throw new NotSupportedException("TrackerClientID data format version not supported.");
            }
        }

        #endregion

        #region public static

        public const int PeerIDLength = 20;
        public const int ClientKeyLength = 4;
        public const int MaxNumWant = 200;

        // num_want sizes the UDP response buffer and the peer list the tracker is asked for, so a negative or huge persisted value is clamped.
        public static int ClampNumWant(int numWant)
        {
            if (numWant < 0)
                return 0;

            if (numWant > MaxNumWant)
                return MaxNumWant;

            return numWant;
        }

        public static byte[] GenerateClientKey()
        {
            byte[] clientKey = new byte[4];
            RandomNumberGenerator.Fill(clientKey);
            return clientKey;
        }

        public static byte[] GeneratePeerID(string AzureusStyleClientID)
        {
            byte[] peerID = new byte[20];

            Buffer.BlockCopy(Encoding.UTF8.GetBytes("-" + AzureusStyleClientID + "-"), 0, peerID, 0, AzureusStyleClientID.Length + 2);

            byte[] buffRnd = new byte[20 - AzureusStyleClientID.Length - 2];
            RandomNumberGenerator.Fill(buffRnd);

            Buffer.BlockCopy(buffRnd, 0, peerID, AzureusStyleClientID.Length + 2, buffRnd.Length);

            return peerID;
        }

        public static TrackerClientID CreateDefaultID()
        {
            return new TrackerClientID(GeneratePeerID("UT3430"), GenerateClientKey(), "uTorrent/343(109551416)(40760)", "gzip", 50, true, true);
        }

        #endregion

        #region public

        public void WriteTo(Stream s)
        {
            BinaryWriter bW = new BinaryWriter(s);

            bW.Write(Encoding.ASCII.GetBytes("ID"));
            bW.Write(Convert.ToByte(1));

            bW.Write(_peerID);
            bW.Write(_clientKey);

            bW.Write(_httpUserAgent);
            bW.Write(_httpAcceptEncoding);

            bW.Write(_numWant);
            bW.Write(_compact);
            bW.Write(_noPeerID);
        }

        #endregion

        #region properties

        public byte[] PeerID
        { get { return _peerID; } }

        public byte[] ClientKey
        { get { return _clientKey; } }

        public string HttpUserAgent
        { get { return _httpUserAgent; } }

        public string HttpAcceptEncoding
        { get { return _httpAcceptEncoding; } }

        public int NumWant
        { get { return _numWant; } }

        public bool Compact
        { get { return _compact; } }

        public bool NoPeerID
        { get { return _noPeerID; } }

        #endregion
    }
}
