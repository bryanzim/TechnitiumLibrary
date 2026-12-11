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
using System.Text;

namespace TechnitiumLibrary.Security.Cryptography
{
    public abstract class CryptoContainer : IDisposable
    {
        #region variables

        const int PBKDF2_ITERATION_COUNT = 200000;
        const int MAX_CIPHERTEXT_LENGTH = 16 * 1024 * 1024;

        SymmetricCryptoKey _containerKey;
        PBKDF2 _kdf;
        HMAC _hmac;
        // 3 = legacy shared AES/HMAC key (still writable so a re-save stays readable); 4 = split keys.
        byte _containerFormatVersion;

        #endregion

        #region constructor

        protected CryptoContainer()
        { }

        protected CryptoContainer(SymmetricEncryptionAlgorithm cryptoAlgo, int keySize, string password)
        {
            SetPassword(cryptoAlgo, keySize, password);
        }

        protected CryptoContainer(string file, string password = null)
        {
            using (FileStream fS = new FileStream(file, FileMode.Open, FileAccess.Read))
            {
                ReadFrom(fS, password);
            }
        }

        protected CryptoContainer(Stream s, string password = null)
        {
            ReadFrom(s, password);
        }

        #endregion

        #region IDisposable

        public void Dispose()
        {
            Dispose(true);
        }

        bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
                ClearCryptoMaterial();

            _disposed = true;
        }

        void ClearCryptoMaterial()
        {
            if (_containerKey != null)
            {
                _containerKey.Dispose();
                _containerKey = null;
            }

            if (_kdf != null)
            {
                _kdf.Dispose();
                _kdf = null;
            }

            if (_hmac != null)
            {
                _hmac.Dispose();
                _hmac = null;
            }
        }

        #endregion

        #region protected abstract

        private void ReadFrom(Stream s, string password)
        {
            byte[] format = new byte[2];
            s.ReadExactly(format, 0, 2);

            if (Encoding.ASCII.GetString(format) != "CC")
                throw new InvalidCryptoContainerException("Invalid CryptoContainer format.");

            switch (s.ReadByte()) //version
            {
                case 0:
                    if (password is not null)
                        throw new InvalidCryptoContainerException("A password-protected CryptoContainer cannot be version 0 plaintext.");

                    ReadPlainTextFrom(s);
                    break;

                case 1:
                case 2:
                    // Version 1 hashes the password once and does not authenticate the ciphertext.
                    // Version 2 uses PBKDF2-HMAC-SHA256, but the HMAC covers only the ciphertext.
                    // The IV is outside that MAC, so it can be changed without detection and the
                    // first CBC plaintext block is malleable. Computing a new MAC after decrypt
                    // cannot prove the IV that was used. Fail closed instead of migrating.
                    // Version 0 remains plaintext. Version 3 authenticates the algorithm, key size, IV, salt, and ciphertext.
                    throw new CryptoException("CryptoContainer format versions 1 and 2 are not supported because they do not authenticate the IV.");

                case 3: // Legacy: AES and HMAC share one derived key. Still readable; new writes use version 4.
                    {
                        if (password == null)
                            throw new InvalidCryptoContainerException("Password required.");

                        SymmetricEncryptionAlgorithm cryptoAlgo = (SymmetricEncryptionAlgorithm)ReadHeaderByte(s);
                        int keySizeBytes = ReadHeaderByte(s);

                        if ((keySizeBytes != 16) && (keySizeBytes != 24) && (keySizeBytes != 32))
                            throw new InvalidCryptoContainerException("CryptoContainer key size is not supported.");

                        byte[] IV = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(IV, 0, IV.Length);

                        byte[] salt = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(salt, 0, salt.Length);

                        byte[] HMAC = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(HMAC, 0, HMAC.Length);

                        byte[] cipherText = ReadCipherText(s, MAX_CIPHERTEXT_LENGTH);

                        byte[] key = null;
                        try
                        {
                            _kdf = PBKDF2.CreateHMACSHA256(password, salt, PBKDF2_ITERATION_COUNT);
                            key = _kdf.GetBytes(keySizeBytes);
                            _hmac = new HMACSHA256(key);

                            byte[] computedHMAC = ComputeContainerHmac(cryptoAlgo, keySizeBytes, IV, salt, cipherText);
                            if (!HmacEquals(HMAC, computedHMAC))
                                throw new CryptoException("Invalid password or data tampered.");

                            _containerKey = new SymmetricCryptoKey(cryptoAlgo, key, IV);
                            _containerFormatVersion = 3;
                            using (MemoryStream cipherStream = new MemoryStream(cipherText, false))
                            using (CryptoStream plainStream = _containerKey.GetCryptoStreamReader(cipherStream))
                                ReadPlainTextFrom(plainStream);
                        }
                        catch
                        {
                            ClearCryptoMaterial();
                            throw;
                        }
                        finally
                        {
                            if (key is not null)
                                CryptographicOperations.ZeroMemory(key);
                        }
                    }
                    break;

                case 4: // PBKDF2-HMAC-SHA256 with separate encryption and MAC keys
                    {
                        if (password == null)
                            throw new InvalidCryptoContainerException("Password required.");

                        SymmetricEncryptionAlgorithm cryptoAlgo = (SymmetricEncryptionAlgorithm)ReadHeaderByte(s);
                        int keySizeBytes = ReadHeaderByte(s);

                        if ((keySizeBytes != 16) && (keySizeBytes != 24) && (keySizeBytes != 32))
                            throw new InvalidCryptoContainerException("CryptoContainer key size is not supported.");

                        byte[] IV = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(IV, 0, IV.Length);

                        byte[] salt = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(salt, 0, salt.Length);

                        byte[] HMAC = new byte[ReadHeaderByte(s)];
                        s.ReadExactly(HMAC, 0, HMAC.Length);

                        byte[] cipherText = ReadCipherText(s, MAX_CIPHERTEXT_LENGTH);

                        byte[] encKey = null;
                        try
                        {
                            _kdf = PBKDF2.CreateHMACSHA256(password, salt, PBKDF2_ITERATION_COUNT);
                            byte[] material = _kdf.GetBytes(keySizeBytes * 2);
                            encKey = new byte[keySizeBytes];
                            byte[] macKey = new byte[keySizeBytes];
                            Buffer.BlockCopy(material, 0, encKey, 0, keySizeBytes);
                            Buffer.BlockCopy(material, keySizeBytes, macKey, 0, keySizeBytes);
                            CryptographicOperations.ZeroMemory(material);

                            _hmac = new HMACSHA256(macKey);
                            CryptographicOperations.ZeroMemory(macKey);

                            byte[] computedHMAC = ComputeContainerHmac(cryptoAlgo, keySizeBytes, IV, salt, cipherText);
                            if (!HmacEquals(HMAC, computedHMAC))
                                throw new CryptoException("Invalid password or data tampered.");

                            _containerKey = new SymmetricCryptoKey(cryptoAlgo, encKey, IV);
                            _containerFormatVersion = 4;
                            using (MemoryStream cipherStream = new MemoryStream(cipherText, false))
                            using (CryptoStream plainStream = _containerKey.GetCryptoStreamReader(cipherStream))
                                ReadPlainTextFrom(plainStream);
                        }
                        catch
                        {
                            ClearCryptoMaterial();
                            throw;
                        }
                        finally
                        {
                            if (encKey is not null)
                                CryptographicOperations.ZeroMemory(encKey);
                        }
                    }
                    break;

                case -1:
                    throw new EndOfStreamException();

                default:
                    throw new InvalidCryptoContainerException("CryptoContainer format version not supported.");
            }
        }

        static int ReadHeaderByte(Stream s)
        {
            int value = s.ReadByte();
            if (value < 0)
                throw new EndOfStreamException();

            return value;
        }

        static byte[] ReadCipherText(Stream s, int maxLength)
        {
            if (s.CanSeek)
            {
                long remaining = s.Length - s.Position;
                if ((remaining < 0) || (remaining > maxLength))
                    throw new InvalidCryptoContainerException("CryptoContainer ciphertext exceeds the allowed maximum.");

                if (remaining == 0)
                    return Array.Empty<byte>();

                byte[] bounded = new byte[(int)remaining];
                s.ReadExactly(bounded, 0, bounded.Length);
                return bounded;
            }

            using (MemoryStream cipherBuffer = new MemoryStream())
            {
                byte[] buffer = new byte[81920];
                int total = 0;

                while (true)
                {
                    int want = maxLength - total + 1;
                    if (want > buffer.Length)
                        want = buffer.Length;

                    int read = s.Read(buffer, 0, want);
                    if (read == 0)
                        return cipherBuffer.ToArray();

                    if (total > (maxLength - read))
                        throw new InvalidCryptoContainerException("CryptoContainer ciphertext exceeds the allowed maximum.");

                    cipherBuffer.Write(buffer, 0, read);
                    total += read;
                }
            }
        }

        protected abstract void ReadPlainTextFrom(Stream s);

        protected abstract void WritePlainTextTo(Stream s);

        static bool HmacEquals(byte[] stored, byte[] computed)
        {
            if ((stored.Length != computed.Length) || (computed.Length == 0))
                return false;

            return CryptographicOperations.FixedTimeEquals(stored, computed);
        }

        byte[] ComputeContainerHmac(SymmetricEncryptionAlgorithm cryptoAlgo, int keySizeBytes, byte[] iv, byte[] salt, byte[] cipherText)
        {
            using (MemoryStream macData = new MemoryStream(5 + iv.Length + salt.Length + cipherText.Length))
            {
                macData.WriteByte((byte)cryptoAlgo);
                macData.WriteByte(Convert.ToByte(keySizeBytes));
                macData.WriteByte(Convert.ToByte(iv.Length));
                macData.Write(iv, 0, iv.Length);
                macData.WriteByte(Convert.ToByte(salt.Length));
                macData.Write(salt, 0, salt.Length);
                macData.Write(cipherText, 0, cipherText.Length);
                macData.Position = 0;

                return _hmac.ComputeHash(macData);
            }
        }

        #endregion

        #region public

        // Writes a sibling temporary file and swaps it in, so a failure or crash while serializing never truncates or half-writes the existing container.
        // An existing container keeps its permissions across the atomic swap; a new one is owner read/write only.
        internal static UnixFileMode SelectTempFileMode(UnixFileMode? existingMode)
        {
            return existingMode ?? (UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        public void SaveAs(string file)
        {
            string fullPath = Path.GetFullPath(file);
            string directory = Path.GetDirectoryName(fullPath)!;
            string tempPath = Path.Combine(directory, "." + Path.GetFileName(fullPath) + "." + Guid.NewGuid().ToString("N") + ".tmp");

            bool destinationExists = File.Exists(fullPath);
            UnixFileMode? existingMode = null;
            if (!OperatingSystem.IsWindows() && destinationExists)
            {
                try
                {
                    existingMode = File.GetUnixFileMode(fullPath);
                }
                catch
                { }
            }

            try
            {
                // New Windows files get an owner-only DACL at creation, before any secret bytes are written.
                // If that ACL cannot be applied, delete the temp file and throw. Existing containers keep their ACL across the swap.
                using (FileStream fS = OpenSaveTempStream(tempPath, existingMode, destinationExists))
                {
                    WriteTo(fS);
                    fS.Flush(true);
                }

                //the swap carries the temp file's mode, so apply the exact mode after umask has had its say
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(tempPath, SelectTempFileMode(existingMode));

                if (File.Exists(fullPath))
                    File.Replace(tempPath, fullPath, null);
                else
                    File.Move(tempPath, fullPath);
            }
            catch
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch
                { }

                throw;
            }
        }

        static FileStream OpenSaveTempStream(string tempPath, UnixFileMode? existingMode, bool destinationExists)
        {
            if (OperatingSystem.IsWindows() && !destinationExists)
                return CreateWindowsOwnerOnlyTemp(tempPath);

            FileStreamOptions options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None
            };

            //Unix: create the temp file private from the start; Windows ignores the mode.
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = SelectTempFileMode(existingMode);

            return new FileStream(tempPath, options);
        }

        // CreateFile applies this DACL as the file comes into existence. A failure leaves no readable secret: SaveAs deletes the temp file and rethrows.
        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        static FileStream CreateWindowsOwnerOnlyTemp(string tempPath)
        {
            System.Security.Principal.SecurityIdentifier owner = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            if (owner is null)
                throw new IOException("Cannot create a CryptoContainer because the current Windows user could not be determined.");

            System.Security.AccessControl.FileSecurity security = new System.Security.AccessControl.FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                owner,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.AccessControlType.Allow));

            // Specific read/write rights. Generic masks fail FileSystemAclExtensions' CreateNew check and still need to seek, reread, and patch the HMAC.
            System.Security.AccessControl.FileSystemRights rights =
                System.Security.AccessControl.FileSystemRights.Read |
                System.Security.AccessControl.FileSystemRights.Write |
                System.Security.AccessControl.FileSystemRights.Synchronize;

            return System.IO.FileSystemAclExtensions.Create(
                new FileInfo(tempPath),
                FileMode.CreateNew,
                rights,
                FileShare.None,
                4096,
                FileOptions.None,
                security);
        }

        public void WriteTo(Stream s)
        {
            // The HMAC is written as a placeholder and patched by seeking back. A forward-only stream would keep that hole.
            if ((_containerKey != null) && !s.CanSeek)
                throw new NotSupportedException("CryptoContainer encryption requires a seekable stream so the HMAC can be written without leaving a MAC hole.");

            s.Write(Encoding.ASCII.GetBytes("CC"), 0, 2); //format

            if (_containerKey == null)
            {
                s.WriteByte((byte)0); //version 0 = plain text
                WritePlainTextTo(s);
            }
            else
            {
                byte[] iv = new byte[_containerKey.IV.Length];
                RandomNumberGenerator.Fill(iv);
                _containerKey.IV = iv;

                // Keep writing the loaded format so a legacy v3 container re-saved with the shared key stays readable.
                // SetPassword upgrades the in-memory keys and format to version 4.
                byte formatVersion = (_containerFormatVersion == 3) ? (byte)3 : (byte)4;
                s.WriteByte(formatVersion);
                s.WriteByte((byte)_containerKey.Algorithm); //CryptoAlgoName
                s.WriteByte(Convert.ToByte(_containerKey.KeySize / 8)); //KeySizeBytes
                s.WriteByte(Convert.ToByte(_containerKey.IV.Length)); //IV Size
                s.Write(_containerKey.IV, 0, _containerKey.IV.Length); //IV
                s.WriteByte(Convert.ToByte(_kdf.Salt.Length)); //salt size
                s.Write(_kdf.Salt, 0, _kdf.Salt.Length); //salt

                //write placeholder for HMAC
                byte[] computedHMAC = new byte[32];
                s.WriteByte(32);
                long hmacPosition = s.Position;
                s.Write(computedHMAC, 0, 32);
                long cipherPosition = s.Position;

                //encrypt data (leaveOpen so disposing the CryptoStream does not close the caller's stream)
                long endPosition;
                using (ICryptoTransform encryptor = _containerKey.GetEncryptor())
                using (CryptoStream c = new CryptoStream(s, encryptor, CryptoStreamMode.Write, leaveOpen: true))
                using (BufferedStream bS = new BufferedStream(c, 16384))
                {
                    WritePlainTextTo(bS);
                    bS.Flush();
                    c.FlushFinalBlock();
                    endPosition = s.Position;
                }

                byte[] cipherText = new byte[endPosition - cipherPosition];
                s.Position = cipherPosition;
                s.ReadExactly(cipherText, 0, cipherText.Length);

                computedHMAC = ComputeContainerHmac(_containerKey.Algorithm, _containerKey.KeySize / 8, _containerKey.IV, _kdf.Salt, cipherText);

                s.Position = hmacPosition;
                s.Write(computedHMAC, 0, 32);

                if (!s.CanSeek)
                    throw new NotSupportedException("CryptoContainer encryption requires a seekable stream so the HMAC can be written without leaving a MAC hole.");

                s.SetLength(endPosition);
                s.Position = endPosition;
            }
        }

        public void SetPassword(SymmetricEncryptionAlgorithm cryptoAlgo, int keySize, string password)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password is required.", nameof(password));

            if (cryptoAlgo != SymmetricEncryptionAlgorithm.Rijndael)
                throw new ArgumentException("CryptoContainer only supports Rijndael.", nameof(cryptoAlgo));

            if ((keySize != 128) && (keySize != 192) && (keySize != 256))
                throw new ArgumentOutOfRangeException(nameof(keySize), "Key size must be 128, 192, or 256 bits.");

            int keySizeBytes = keySize / 8;
            PBKDF2 kdf = PBKDF2.CreateHMACSHA256(password, keySizeBytes, PBKDF2_ITERATION_COUNT);
            byte[] material = kdf.GetBytes(keySizeBytes * 2);
            byte[] encKey = new byte[keySizeBytes];
            byte[] macKey = new byte[keySizeBytes];
            Buffer.BlockCopy(material, 0, encKey, 0, keySizeBytes);
            Buffer.BlockCopy(material, keySizeBytes, macKey, 0, keySizeBytes);
            CryptographicOperations.ZeroMemory(material);

            SymmetricCryptoKey containerKey = new SymmetricCryptoKey(cryptoAlgo, encKey);
            CryptographicOperations.ZeroMemory(encKey);
            HMAC hmac = new HMACSHA256(macKey);
            CryptographicOperations.ZeroMemory(macKey);

            // Swap first and release the replaced key material afterwards, so a failure above leaves the previous password in effect.
            SymmetricCryptoKey oldContainerKey = _containerKey;
            PBKDF2 oldKdf = _kdf;
            HMAC oldHmac = _hmac;

            _kdf = kdf;
            _containerKey = containerKey;
            _hmac = hmac;
            _containerFormatVersion = 4;

            oldContainerKey?.Dispose();
            oldKdf?.Dispose();
            oldHmac?.Dispose();
        }

        public void ChangePassword(string password = null)
        {
            if (_containerKey == null)
                throw new CryptoException("Cannot change password. Use SetPassword() instead.");

            if (password == null)
            {
                // Removing the password must not leave the old key, KDF, and HMAC alive.
                SymmetricCryptoKey oldContainerKey = _containerKey;
                PBKDF2 oldKdf = _kdf;
                HMAC oldHmac = _hmac;

                _containerKey = null;
                _kdf = null;
                _hmac = null;
                _containerFormatVersion = 0;

                oldContainerKey.Dispose();
                oldKdf?.Dispose();
                oldHmac?.Dispose();
            }
            else
            {
                SetPassword(_containerKey.Algorithm, _containerKey.KeySize, password);
            }
        }

        #endregion
    }
}
