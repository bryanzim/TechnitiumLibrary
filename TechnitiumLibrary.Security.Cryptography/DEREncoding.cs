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
using System.Security.Cryptography;

namespace TechnitiumLibrary.Security.Cryptography
{

    /* Distinguished Encoding Rules
     * 
     * ASN.1 Type System
     * bits 7, 6 = CLASS
     * bit 5 = FORM
     * 
     * bit7 bit6    CLASS
     * 0    0       UNIVERSAL
     * 0    1       APPLICATION
     * 1    0       context-defined
     * 1    1       PRIVATE
     * 
     * bit5     FORM
     * 0        primitive
     * 1        constructed
     * 
     * reference: https://msdn.microsoft.com/en-us/library/windows/desktop/dd408078(v=vs.85).aspx
     */

    public enum DEREncodingASN1Type : byte
    {
        BIT_STRING = 0x03, //UNIVERSAL; Primitive
        BOOLEAN = 0x01, //UNIVERSAL; Primitive
        INTEGER = 0x02, //UNIVERSAL; Primitive
        NULL = 0x05, //UNIVERSAL; Primitive
        OBJECT_IDENTIFIER = 0x06, //UNIVERSAL; Primitive
        OCTET_STRING = 0x04, //UNIVERSAL; Primitive
        UNICODE_STRING = 0x1E,  //BMPString; UNIVERSAL; Primitive
        IA5_STRING = 0x16, //UNIVERSAL; Primitive
        PRINTABLE_STRING = 0x13, //UNIVERSAL; Primitive
        TeletexString = 0x14, //UNIVERSAL; Primitive
        UTF8_STRING = 0x0C, //UNIVERSAL; Primitive
        SEQUENCE = 0x30, //UNIVERSAL; constructed
        SET = 0x31 //UNIVERSAL; constructed
    }

    public class DEREncoding
    {
        #region variables

        readonly DEREncodingASN1Type _type;
        readonly byte[] _value;

        #endregion

        #region constructor

        private DEREncoding(DEREncodingASN1Type type, byte[] value)
        {
            _type = type;
            _value = value;
        }

        #endregion

        #region static

        public static DEREncoding Decode(byte[] data)
        {
            using (MemoryStream mS = new MemoryStream(data))
            {
                return Decode(mS);
            }
        }

        public static DEREncoding Decode(Stream s)
        {
            const int MaxBufferLength = 16 * 1024 * 1024;

            int typeByte = s.ReadByte();
            if (typeByte < 0)
                throw new EndOfStreamException();

            DEREncodingASN1Type type = (DEREncodingASN1Type)typeByte;

            int length1 = s.ReadByte();
            if (length1 < 0)
                throw new EndOfStreamException();

            int valueLength;

            if (length1 > 127)
            {
                int numberLenBytes = length1 & 0x7F;
                if ((numberLenBytes < 1) || (numberLenBytes > 4))
                    throw new IOException("DER encoding length not supported.");

                byte[] valueBytes = new byte[numberLenBytes];
                s.ReadExactly(valueBytes, 0, numberLenBytes);

                // X.690 DER requires the shortest length encoding.
                if (valueBytes[0] == 0)
                    throw new IOException("DER encoding length is not canonical.");

                valueLength = 0;

                for (int i = 0; i < numberLenBytes; i++)
                    valueLength = (valueLength << 8) | valueBytes[i];

                if (valueLength < 0)
                    throw new IOException("DER encoding length not supported.");

                if (valueLength < 128)
                    throw new IOException("DER encoding length is not canonical.");
            }
            else
            {
                valueLength = length1;
            }

            if (valueLength > MaxBufferLength)
                throw new IOException("DER encoding length exceeds the allowed maximum.");

            if (s.CanSeek && (valueLength > (s.Length - s.Position)))
                throw new EndOfStreamException();

            // Read in chunks so a large length with a stalled peer does not allocate the full buffer first.
            byte[] value = ReadExact(s, valueLength);

            return new DEREncoding(type, value);
        }

        static byte[] ReadExact(Stream s, int length)
        {
            if (length == 0)
                return Array.Empty<byte>();

            // Grow only as bytes arrive so a large declared length cannot pin MaxBufferLength on a stall.
            using (MemoryStream copy = new MemoryStream(Math.Min(length, 8192)))
            {
                byte[] chunk = new byte[Math.Min(8192, length)];
                int remaining = length;

                while (remaining > 0)
                {
                    int toRead = Math.Min(chunk.Length, remaining);
                    int read = s.Read(chunk, 0, toRead);
                    if (read < 1)
                        throw new EndOfStreamException();

                    copy.Write(chunk, 0, read);
                    remaining -= read;
                }

                return copy.ToArray();
            }
        }

        public static void Encode(DEREncodingASN1Type type, byte[] value, Stream s)
        {
            s.WriteByte((byte)type);

            int valueLength = value.Length;

            if (valueLength < 128)
            {
                s.WriteByte((byte)valueLength);
            }
            else
            {
                int lengthByteCount = 0;
                int remainingLength = valueLength;

                while (remainingLength > 0)
                {
                    lengthByteCount++;
                    remainingLength >>= 8;
                }

                s.WriteByte((byte)(0x80 | lengthByteCount));

                for (int shift = (lengthByteCount - 1) * 8; shift >= 0; shift -= 8)
                    s.WriteByte((byte)(valueLength >> shift));
            }

            s.Write(value, 0, valueLength);
        }

        public static void EncodeIntegerValue(byte[] value, Stream s)
        {
            if ((value is null) || (value.Length == 0))
                throw new ArgumentException("DER integer value is empty.", nameof(value));

            int start = 0;

            while ((start < (value.Length - 1)) && (value[start] == 0) && ((value[start + 1] & 0x80) == 0))
                start++;

            int contentLength = value.Length - start;

            if ((value[start] & 0x80) > 0)
            {
                byte[] valInt = new byte[contentLength + 1];
                Buffer.BlockCopy(value, start, valInt, 1, contentLength);

                Encode(DEREncodingASN1Type.INTEGER, valInt, s);
            }
            else if (start == 0)
            {
                Encode(DEREncodingASN1Type.INTEGER, value, s);
            }
            else
            {
                byte[] valInt = new byte[contentLength];
                Buffer.BlockCopy(value, start, valInt, 0, contentLength);

                Encode(DEREncodingASN1Type.INTEGER, valInt, s);
            }
        }

        public static RSAParameters DecodeRSAPrivateKey(byte[] data)
        {
            using (MemoryStream mS = new MemoryStream(data))
            {
                return DecodeRSAPrivateKey(mS);
            }
        }

        public static RSAParameters DecodeRSAPrivateKey(Stream s)
        {
            DEREncoding seq = Decode(s);
            EnsureType(seq, DEREncodingASN1Type.SEQUENCE);

            using (Stream seqStream = seq.GetValueStream())
            {
                DEREncoding objVer = Decode(seqStream);
                EnsureType(objVer, DEREncodingASN1Type.INTEGER);

                if ((objVer.Value is null) || (objVer.Value.Length != 1) || (objVer.Value[0] != 0))
                    throw new IOException("Invalid version number for RSA private key data.");

                DEREncoding objModulus = DecodeInteger(seqStream);
                byte[] modulus = objModulus.GetIntegerValue();
                // Reject weak and oversized moduli before the caller imports these parameters.
                EnsureRsaModulusSize(modulus);

                DEREncoding objExponent = DecodeInteger(seqStream);
                DEREncoding objD = DecodeInteger(seqStream);
                DEREncoding objP = DecodeInteger(seqStream);
                DEREncoding objQ = DecodeInteger(seqStream);
                DEREncoding objDP = DecodeInteger(seqStream);
                DEREncoding objDQ = DecodeInteger(seqStream);
                DEREncoding objInverseQ = DecodeInteger(seqStream);

                RSAParameters parameters = new RSAParameters();

                parameters.Modulus = modulus;
                parameters.Exponent = objExponent.GetIntegerValue();
                AsymmetricCryptoKey.EnsureRsaPublicExponentBound(parameters.Exponent);
                parameters.D = objD.GetIntegerValue();
                parameters.P = objP.GetIntegerValue();
                parameters.Q = objQ.GetIntegerValue();
                parameters.DP = objDP.GetIntegerValue();
                parameters.DQ = objDQ.GetIntegerValue();
                parameters.InverseQ = objInverseQ.GetIntegerValue();

                if (seqStream.Position != seqStream.Length)
                    throw new IOException("RSA private key SEQUENCE contains trailing data.");

                return parameters;
            }
        }

        internal static void EnsureRsaModulusSize(byte[] modulus)
        {
            int bits = MeasureUnsignedBitLength(modulus);
            if (bits > AsymmetricCryptoKey.MaxRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at most " + AsymmetricCryptoKey.MaxRsaKeySizeBits + " bits.");

            if (bits < AsymmetricCryptoKey.MinRsaKeySizeBits)
                throw new CryptoException("RSA key size must be at least " + AsymmetricCryptoKey.MinRsaKeySizeBits + " bits.");
        }

        static int MeasureUnsignedBitLength(byte[] value)
        {
            if ((value is null) || (value.Length == 0))
                return 0;

            int i = 0;
            while ((i < value.Length) && (value[i] == 0))
                i++;

            if (i == value.Length)
                return 0;

            return ((value.Length - i) * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)value[i]) + 24;
        }

        public static byte[] EncodeRSAPrivateKey(RSAParameters parameters)
        {
            using (MemoryStream mS = new MemoryStream())
            {
                EncodeRSAPrivateKey(parameters, mS);

                return mS.ToArray();
            }
        }

        public static void EncodeRSAPrivateKey(RSAParameters parameters, Stream s)
        {
            using (MemoryStream seqStream = new MemoryStream())
            {
                Encode(DEREncodingASN1Type.INTEGER, new byte[] { 0 }, seqStream); //version

                EncodeIntegerValue(parameters.Modulus, seqStream);
                EncodeIntegerValue(parameters.Exponent, seqStream);
                EncodeIntegerValue(parameters.D, seqStream);
                EncodeIntegerValue(parameters.P, seqStream);
                EncodeIntegerValue(parameters.Q, seqStream);
                EncodeIntegerValue(parameters.DP, seqStream);
                EncodeIntegerValue(parameters.DQ, seqStream);
                EncodeIntegerValue(parameters.InverseQ, seqStream);

                //write sequence to output stream
                Encode(DEREncodingASN1Type.SEQUENCE, seqStream.ToArray(), s);
            }
        }

        public static RSAParameters DecodeRSAPublicKey(byte[] data)
        {
            using (MemoryStream mS = new MemoryStream(data))
            {
                return DecodeRSAPublicKey(mS);
            }
        }

        public static RSAParameters DecodeRSAPublicKey(Stream s)
        {
            DEREncoding seq = Decode(s);
            EnsureType(seq, DEREncodingASN1Type.SEQUENCE);

            using (Stream seqStream = seq.GetValueStream())
            {
                DEREncoding objModulus = DecodeInteger(seqStream);
                DEREncoding objExponent = DecodeInteger(seqStream);

                RSAParameters parameters = new RSAParameters();

                parameters.Modulus = objModulus.GetIntegerValue();
                EnsureRsaModulusSize(parameters.Modulus);
                parameters.Exponent = objExponent.GetIntegerValue();
                AsymmetricCryptoKey.EnsureRsaPublicExponentBound(parameters.Exponent);

                if (seqStream.Position != seqStream.Length)
                    throw new IOException("RSA public key SEQUENCE contains trailing data.");

                return parameters;
            }
        }

        public static byte[] EncodeRSAPublicKey(RSAParameters parameters)
        {
            using (MemoryStream mS = new MemoryStream())
            {
                EncodeRSAPublicKey(parameters, mS);

                return mS.ToArray();
            }
        }

        public static void EncodeRSAPublicKey(RSAParameters parameters, Stream s)
        {
            using (MemoryStream seqStream = new MemoryStream())
            {
                EncodeIntegerValue(parameters.Modulus, seqStream);
                EncodeIntegerValue(parameters.Exponent, seqStream);

                //write sequence to output stream
                Encode(DEREncodingASN1Type.SEQUENCE, seqStream.ToArray(), s);
            }
        }

        #endregion

        #region public

        public Stream GetValueStream()
        {
            return new MemoryStream(_value, false);
        }

        public void Encode(Stream s)
        {
            Encode(_type, _value, s);
        }

        public byte[] GetIntegerValue()
        {
            if ((_value.Length > 1) && (_value[0] == 0))
            {
                // X.690 §8.3.2: a leading 0x00 is only allowed to keep the value positive.
                if ((_value[1] & 0x80) == 0)
                    throw new IOException("DER INTEGER encoding is not canonical.");

                byte[] valInt = new byte[_value.Length - 1];
                Buffer.BlockCopy(_value, 1, valInt, 0, valInt.Length);
                return valInt;
            }

            // PKCS#1 RSA INTEGERs are non-negative; MSB set without a 0x00 pad is ASN.1-negative (X.690 §8.3).
            if ((_value[0] & 0x80) != 0)
                throw new IOException("DER INTEGER must be non-negative.");

            return _value;
        }

        static DEREncoding DecodeInteger(Stream s)
        {
            DEREncoding encoding = Decode(s);
            EnsureType(encoding, DEREncodingASN1Type.INTEGER);
            // X.690 §8.3.1: INTEGER content must contain at least one octet.
            if ((encoding.Value is null) || (encoding.Value.Length < 1))
                throw new IOException("DER INTEGER encoding is empty.");

            return encoding;
        }

        static void EnsureType(DEREncoding encoding, DEREncodingASN1Type expected)
        {
            if (encoding.Type != expected)
                throw new IOException("Unexpected DER type.");
        }

        #endregion

        #region properties

        public DEREncodingASN1Type Type
        { get { return _type; } }

        public byte[] Value
        { get { return _value; } }

        #endregion
    }
}
