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
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Tor
{
    public enum TorProxyType
    {
        None = 0,
        Http = 1,
        Https = 2,
        Socks4 = 3,
        Socks5 = 4
    }

    public class TorController : IDisposable
    {
        #region variables

        readonly object _lock = new object();

        readonly string _torExecutableFilePath;
        int _controlPort; // 0 selects an ephemeral loopback port so a pre-bound 9051 cannot steal AUTHENTICATE.
        bool _controlPortCallerSet; // true when ControlPort was set explicitly; ephemeral ports are re-allocated each Start.
        IPEndPoint _Socks5EP;

        TorProxyType _proxyType = TorProxyType.None;
        string _proxyHost;
        int _proxyPort;
        NetworkCredential _proxyCredential;

        Process _process;
        Socket _socket;
        string _configPath;

        StreamWriter _sW;
        StreamReader _sR;

        #endregion

        #region constructor

        public TorController(string torExecutableFilePath)
        {
            if (!File.Exists(torExecutableFilePath))
                throw new ArgumentException("Tor executable file was not found: " + torExecutableFilePath);

            _torExecutableFilePath = torExecutableFilePath;
        }

        #endregion

        #region IDisposable

        bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
                Stop();

            _disposed = true;
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        #endregion

        #region private

        // RFC 2440 iterated-and-salted S2K (SHA-1), Tor control-spec "16:" encoding.
        // Computed in-process so the live control password never appears on a process command line.
        internal static string HashControlPassword(string password, byte[] salt = null, byte indicator = 96)
        {
            if (password is null)
                throw new ArgumentNullException(nameof(password));

            if (salt is null)
            {
                salt = new byte[8];
                RandomNumberGenerator.Fill(salt);
            }
            else if (salt.Length != 8)
            {
                throw new ArgumentException("Tor control password salt must be 8 bytes.", nameof(salt));
            }

            int count = (16 + (indicator & 15)) << ((indicator >> 4) + 6);
            byte[] passphrase = Encoding.UTF8.GetBytes(password);
            byte[] material = new byte[salt.Length + passphrase.Length];
            Buffer.BlockCopy(salt, 0, material, 0, salt.Length);
            Buffer.BlockCopy(passphrase, 0, material, salt.Length, passphrase.Length);

            using (IncrementalHash sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1))
            {
                int written = 0;
                while (written < count)
                {
                    int toWrite = Math.Min(material.Length, count - written);
                    sha1.AppendData(material.AsSpan(0, toWrite));
                    written += toWrite;
                }

                byte[] hash = sha1.GetHashAndReset();
                byte[] payload = new byte[salt.Length + 1 + hash.Length];
                Buffer.BlockCopy(salt, 0, payload, 0, salt.Length);
                payload[salt.Length] = indicator;
                Buffer.BlockCopy(hash, 0, payload, salt.Length + 1, hash.Length);
                return "16:" + Convert.ToHexString(payload);
            }
        }

        private string HashPassword(string password)
        {
            return HashControlPassword(password);
        }

        // Keep hashed control password and proxy credentials owner-readable only when the OS supports it.
        internal static void WritePrivateConfigFile(string path, string contents)
        {
            if (path is null)
                throw new ArgumentNullException(nameof(path));

            if (contents is null)
                throw new ArgumentNullException(nameof(contents));

            // Replace any leftover file/symlink so UnixCreateMode applies and we do not follow a planted link.
            try { File.Delete(path); } catch { }

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
            {
                using (FileStream stream = new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    Options = FileOptions.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
                }))
                using (StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(contents);
                }

                return;
            }

            if (OperatingSystem.IsWindows())
            {
                WriteOwnerOnlyConfigFileWindows(path, contents);
                return;
            }

            File.WriteAllText(path, contents);
        }

        // Windows: create the file with a protected DACL (no inherited ACEs) granting only the current user, so the control hash and proxy credentials are not readable by other local users.
        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        private static void WriteOwnerOnlyConfigFileWindows(string path, string contents)
        {
            System.Security.Principal.SecurityIdentifier owner = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            if (owner is null)
                throw new TorControllerException("Unable to determine the current user for the Tor configuration file ACL.");

            System.Security.AccessControl.FileSecurity security = new System.Security.AccessControl.FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(owner, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));

            using (FileStream stream = System.IO.FileSystemAclExtensions.Create(new FileInfo(path), FileMode.CreateNew, System.Security.AccessControl.FileSystemRights.WriteData | System.Security.AccessControl.FileSystemRights.ReadPermissions | System.Security.AccessControl.FileSystemRights.ChangePermissions, FileShare.None, 4096, FileOptions.None, security))
            using (StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                writer.Write(contents);
            }
        }

        internal static string FormatSocksPortArgument(IPEndPoint socksEndPoint)
        {
            if (socksEndPoint == null)
                socksEndPoint = new IPEndPoint(IPAddress.Loopback, 9050);

            return "--SocksPort " + socksEndPoint.ToString();
        }

        internal static bool UsesV3OnionKey(string key)
        {
            if (string.IsNullOrEmpty(key))
                return true;

            if (key.Equals("NEW:BEST", StringComparison.OrdinalIgnoreCase))
                return true;

            if (key.StartsWith("ED25519-V3:", StringComparison.OrdinalIgnoreCase))
                return true;

            return false;
        }

        internal static string BuildAddOnionCommand(string key, int virtualPort, IPEndPoint localHiddenEP, string clientBasicAuthUser, string clientBasicAuthCookie)
        {
            if (string.IsNullOrEmpty(key))
                key = "NEW:BEST";

            if (UsesV3OnionKey(key) && (clientBasicAuthUser != null))
                throw new ArgumentException("Tor v3 onion services do not support BasicAuth client authentication.", nameof(clientBasicAuthUser));

            string command = "ADD_ONION " + key;

            if (clientBasicAuthUser != null)
                command += " Flags=BasicAuth";

            command += " Port=" + virtualPort.ToString(System.Globalization.CultureInfo.InvariantCulture);

            if (localHiddenEP != null)
                command += "," + localHiddenEP.ToString();

            if (clientBasicAuthUser != null)
                command += " ClientAuth=" + clientBasicAuthUser + (clientBasicAuthCookie == null ? "" : ":" + clientBasicAuthCookie);

            return command;
        }

        // Holds the ephemeral loopback port until Tor is started so another process cannot race-bind it between release and Tor's bind.
        static Socket AllocateEphemeralLoopbackPortHolder(out int port)
        {
            Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.ExclusiveAddressUse = true;
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            port = ((IPEndPoint)listener.LocalEndPoint!).Port;
            return listener;
        }

        internal static void ValidateTorToken(string value, string paramName, bool required)
        {
            if (string.IsNullOrEmpty(value))
            {
                if (!required)
                    return;

                if (value == null)
                    throw new ArgumentNullException(paramName);

                throw new ArgumentException("Value cannot be empty.", paramName);
            }

            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                // '#' starts a torrc comment; '\' continues a line. Both corrupt credential lines.
                if ((c == ' ') || (c == '"') || (c == '#') || (c == '\\') || char.IsControl(c))
                    throw new ArgumentException("Value contains a space, quote, comment, continuation, or control character.", paramName);
            }
        }

        void ValidateProxyArguments()
        {
            if (_proxyType == TorProxyType.None)
                return;

            if (_proxyHost != null)
                ValidateTorToken(_proxyHost, nameof(ProxyHost), true);

            if ((_proxyCredential != null) && (_proxyType != TorProxyType.Socks4))
            {
                ValidateTorToken(_proxyCredential.UserName, "UserName", true);
                ValidateTorToken(_proxyCredential.Password, "Password", true);
            }
        }

        #endregion

        #region public

        public void Start(int connectionTimeout = 10000)
        {
            lock (_lock)
            {
                if (IsRunning)
                    return;

                ValidateProxyArguments();

                string password;

                {
                    Span<byte> buffer = stackalloc byte[32];
                    RandomNumberGenerator.Fill(buffer);

                    password = Convert.ToHexString(buffer).ToLower();
                }

                string dataDir = Path.Combine(Path.GetDirectoryName(_torExecutableFilePath), "data");
                if (!Directory.Exists(dataDir))
                    Directory.CreateDirectory(dataDir);

                if (_Socks5EP == null)
                    _Socks5EP = new IPEndPoint(IPAddress.Loopback, 9050); //default

                Socket controlPortHolder = null;
                // Always re-hold an ephemeral port on each Start so a Stop/Start cycle cannot reuse a known port without the holder.
                if (!_controlPortCallerSet)
                    controlPortHolder = AllocateEphemeralLoopbackPortHolder(out _controlPort);

                // Proxy credentials stay in a torrc under DataDirectory so they are not on the process command line.
                string configPath = Path.Combine(dataDir, "technitium.torrc");
                StringBuilder config = new StringBuilder();
                config.Append("DataDirectory ").Append(QuoteTorrcValue(dataDir)).Append('\n');
                config.Append("ControlPort ").Append(_controlPort).Append('\n');
                config.Append("HashedControlPassword ").Append(HashPassword(password)).Append('\n');
                config.Append("SocksPort ").Append(_Socks5EP.ToString()).Append('\n');
                config.Append(FormatProxyTorrcLines(_proxyType, _proxyHost, _proxyPort, _proxyCredential));

                try
                {
                    WritePrivateConfigFile(configPath, config.ToString());
                    _configPath = configPath;
                }
                catch
                {
                    controlPortHolder?.Dispose();
                    if (!_controlPortCallerSet)
                        _controlPort = 0;
                    throw;
                }

                string arguments = "-f \"" + configPath + "\"";

                ProcessStartInfo processInfo = new ProcessStartInfo(_torExecutableFilePath, arguments);

                processInfo.UseShellExecute = false;
                processInfo.CreateNoWindow = true;

                Process process;

                try
                {
                    process = Process.Start(processInfo);
                }
                catch
                {
                    controlPortHolder?.Dispose();
                    TryDeleteTorrc(_configPath);
                    _configPath = null;
                    if (!_controlPortCallerSet)
                        _controlPort = 0;
                    throw;
                }

                if (process is null)
                {
                    controlPortHolder?.Dispose();
                    TryDeleteTorrc(_configPath);
                    _configPath = null;
                    if (!_controlPortCallerSet)
                        _controlPort = 0;
                    throw new TorControllerException("Unable to start the Tor process.");
                }

                // Release the hold only after Tor is running so the race window is limited to Tor's own bind.
                controlPortHolder?.Dispose();
                controlPortHolder = null;

                int retry = 1;
                while (true)
                {
                    try
                    {
                        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        _socket.ReceiveTimeout = 5000;
                        _socket.SendTimeout = 5000;
                        _socket.Connect(IPAddress.Loopback, _controlPort, connectionTimeout);

                        // Do not send the control password until the peer is the Tor process we started (Windows owner-PID check).
                        if (OperatingSystem.IsWindows() && (_socket.RemoteEndPoint is IPEndPoint controlPeer))
                        {
                            bool? ownedByTor = TunnelProxy.TryGetWindowsPeerOwnedByProcess(controlPeer, process.Id);
                            if (ownedByTor != true)
                            {
                                try { _socket.Dispose(); } catch { }
                                _socket = null;
                                throw new TorControllerException("Refusing to authenticate: ControlPort peer is not the Tor process.");
                            }
                        }

                        NetworkStream stream = new NetworkStream(_socket);

                        _sR = new StreamReader(stream);
                        _sW = new StreamWriter(stream);
                        _sW.AutoFlush = true;

                        _sW.WriteLine("AUTHENTICATE \"" + password + "\"");
                        string response = ReadReply();
                        if (!response.StartsWith("250 "))
                            throw new TorControllerException("Authentication failed: " + response);

                        _sW.WriteLine("SETCONF __OwningControllerProcess=" + Environment.ProcessId);
                        response = ReadReply();
                        if (!response.StartsWith("250 "))
                            throw new TorControllerException("Server returned: " + response);

                        _sW.WriteLine("TAKEOWNERSHIP");
                        response = ReadReply();
                        if (!response.StartsWith("250 "))
                            throw new TorControllerException("Server returned: " + response);

                        _process = process;

                        // Tor has read its configuration and accepted our credentials; the torrc (proxy credentials, hashed control password) is no longer needed.
                        TryDeleteTorrc(_configPath);
                        _configPath = null;
                        break;
                    }
                    catch
                    {
                        if (_socket != null)
                            _socket.Dispose();

                        if (retry < 3)
                        {
                            retry++;
                            Thread.Sleep(2000); //wait before retrying
                        }
                        else
                        {
                            try
                            {
                                process.Kill();
                            }
                            catch
                            { }

                            TryDeleteTorrc(_configPath);
                            _configPath = null;
                            if (!_controlPortCallerSet)
                                _controlPort = 0;
                            throw;
                        }
                    }
                }
            }
        }

        public void Stop(int waitTimeout = 10000)
        {
            lock (_lock)
            {
                // Clean up whenever we own a process handle, even if Tor already exited.
                if (_process != null)
                {
                    try
                    {
                        if (!_process.HasExited)
                            Shutdown();
                    }
                    catch
                    { }

                    try
                    {
                        if ((_socket != null) && _socket.Connected)
                            _socket.Shutdown(SocketShutdown.Both);
                    }
                    catch
                    { }

                    try { _socket?.Dispose(); } catch { }
                    try { _sW?.Dispose(); } catch { }
                    try { _sR?.Dispose(); } catch { }

                    try
                    {
                        if (!_process.HasExited && !_process.WaitForExit(waitTimeout))
                            _process.Kill();
                    }
                    catch
                    { }

                    try { _process.Dispose(); } catch { }
                    _process = null;
                    _socket = null;
                    _sW = null;
                    _sR = null;
                }

                // Always clear torrc, including after a failed Start that never set _process.
                TryDeleteTorrc(_configPath);
                _configPath = null;

                // Drop ephemeral ports so the next Start re-holds a fresh port; caller-set ports stay.
                if (!_controlPortCallerSet)
                    _controlPort = 0;
            }
        }

        // torrc quoted-string syntax: wrap in double quotes and backslash-escape '\' and '"'; line breaks cannot be represented.
        internal static string QuoteTorrcValue(string value)
        {
            if (value is null)
                throw new ArgumentNullException(nameof(value));

            StringBuilder quoted = new StringBuilder(value.Length + 2);
            quoted.Append('"');

            foreach (char c in value)
            {
                if ((c == '\r') || (c == '\n') || (c == '\0'))
                    throw new ArgumentException("Value cannot contain line breaks or NUL characters.", nameof(value));

                if ((c == '\\') || (c == '"'))
                    quoted.Append('\\');

                quoted.Append(c);
            }

            quoted.Append('"');
            return quoted.ToString();
        }

        internal static void TryDeleteTorrc(string path)
        {
            if (string.IsNullOrEmpty(path))
                return;

            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch
            { }
        }

        internal const int MaxControlLineLength = 64 * 1024;

        string ReadReply()
        {
            string response = ReadTorLine(_sR, MaxControlLineLength);
            if (response is null)
                throw new TorControllerException("Control connection closed.");

            return response;
        }

        internal static string ReadTorLine(TextReader reader, int maxLength)
        {
            if (reader == null)
                throw new ArgumentNullException(nameof(reader));

            if (maxLength < 1)
                throw new ArgumentOutOfRangeException(nameof(maxLength));

            StringBuilder line = new StringBuilder();
            bool sawCarriageReturn = false;

            while (true)
            {
                int next = reader.Read();
                if (next < 0)
                {
                    if (line.Length == 0)
                        return null;

                    return line.ToString();
                }

                char value = (char)next;

                if (sawCarriageReturn)
                {
                    if (value == '\n')
                        return line.ToString();

                    if (line.Length >= maxLength)
                        throw new TorControllerException("Tor control line exceeds the allowed maximum.");

                    line.Append('\r');
                    sawCarriageReturn = false;
                }

                if (value == '\r')
                {
                    sawCarriageReturn = true;
                    continue;
                }

                if (value == '\n')
                    return line.ToString();

                if (line.Length >= maxLength)
                    throw new TorControllerException("Tor control line exceeds the allowed maximum.");

                line.Append(value);
            }
        }

        internal static string FormatProxyTorrcLines(TorProxyType proxyType, string proxyHost, int proxyPort, NetworkCredential credential)
        {
            if (proxyType == TorProxyType.None)
                return "";

            StringBuilder lines = new StringBuilder();
            string endpoint = proxyHost + (proxyPort == 0 ? "" : ":" + proxyPort);

            switch (proxyType)
            {
                case TorProxyType.Http:
                    lines.Append("HTTPProxy ").Append(endpoint).Append('\n');
                    if (credential != null)
                        lines.Append("HTTPProxyAuthenticator ").Append(credential.UserName).Append(':').Append(credential.Password).Append('\n');
                    break;

                case TorProxyType.Https:
                    lines.Append("HTTPSProxy ").Append(endpoint).Append('\n');
                    if (credential != null)
                        lines.Append("HTTPSProxyAuthenticator ").Append(credential.UserName).Append(':').Append(credential.Password).Append('\n');
                    break;

                case TorProxyType.Socks4:
                    lines.Append("Socks4Proxy ").Append(endpoint).Append('\n');
                    break;

                case TorProxyType.Socks5:
                    lines.Append("Socks5Proxy ").Append(endpoint).Append('\n');
                    if (credential != null)
                    {
                        lines.Append("Socks5ProxyUsername ").Append(credential.UserName).Append('\n');
                        lines.Append("Socks5ProxyPassword ").Append(credential.Password).Append('\n');
                    }
                    break;
            }

            return lines.ToString();
        }

        public void Shutdown()
        {
            lock (_lock)
            {
                _sW.WriteLine("SIGNAL SHUTDOWN");
                string response = ReadReply();
                if (!response.StartsWith("250 "))
                    throw new TorControllerException("Server returned: " + response);
            }
        }

        public void SwitchCircuit()
        {
            lock (_lock)
            {
                _sW.WriteLine("SIGNAL NEWNYM");
                string response = ReadReply();
                if (!response.StartsWith("250 "))
                    throw new TorControllerException("Server returned: " + response);
            }
        }

        public void ClearDnsCache()
        {
            lock (_lock)
            {
                _sW.WriteLine("SIGNAL CLEARDNSCACHE");
                string response = ReadReply();
                if (!response.StartsWith("250 "))
                    throw new TorControllerException("Server returned: " + response);
            }
        }

        public void ImmediateShutdown()
        {
            lock (_lock)
            {
                _sW.WriteLine("SIGNAL HALT");
                string response = ReadReply();
                if (!response.StartsWith("250 "))
                    throw new TorControllerException("Server returned: " + response);
            }
        }

        public TorHiddenServiceInfo CreateHiddenService(int virtualPort, IPEndPoint localHiddenEP = null, string clientBasicAuthUser = null, string clientBasicAuthCookie = null)
        {
            lock (_lock)
            {
                ValidateTorToken(clientBasicAuthUser, nameof(clientBasicAuthUser), false);
                ValidateTorToken(clientBasicAuthCookie, nameof(clientBasicAuthCookie), false);

                _sW.WriteLine(BuildAddOnionCommand("NEW:BEST", virtualPort, localHiddenEP, clientBasicAuthUser, clientBasicAuthCookie));
                return new TorHiddenServiceInfo(_sR);
            }
        }

        public TorHiddenServiceInfo CreateHiddenService(int virtualPort, string privateKey, IPEndPoint localHiddenEP = null, string clientBasicAuthUser = null, string clientBasicAuthCookie = null)
        {
            lock (_lock)
            {
                ValidateTorToken(privateKey, nameof(privateKey), true);
                ValidateTorToken(clientBasicAuthUser, nameof(clientBasicAuthUser), false);
                ValidateTorToken(clientBasicAuthCookie, nameof(clientBasicAuthCookie), false);

                _sW.WriteLine(BuildAddOnionCommand(privateKey, virtualPort, localHiddenEP, clientBasicAuthUser, clientBasicAuthCookie));
                return new TorHiddenServiceInfo(_sR);
            }
        }

        public void DeleteHiddenService(string serviceId)
        {
            lock (_lock)
            {
                ValidateTorToken(serviceId, nameof(serviceId), true);

                _sW.WriteLine("DEL_ONION " + serviceId);
                string response = ReadReply();
                if (!response.StartsWith("250 "))
                    throw new TorControllerException("Server returned: " + response);
            }
        }

        #endregion

        #region properties

        public string TorExecutableFile
        { get { return _torExecutableFilePath; } }

        public bool IsRunning
        {
            get
            {
                lock (_lock)
                {
                    Process process = _process;
                    if (process is null)
                        return false;

                    try
                    {
                        return !process.HasExited;
                    }
                    catch (Exception ex) when ((ex is InvalidOperationException) || (ex is System.ComponentModel.Win32Exception))
                    {
                        return false; //process object disposed or unavailable
                    }
                }
            }
        }

        public int ControlPort
        {
            get { return _controlPort; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _controlPort = value;
                _controlPortCallerSet = value != 0;
            }
        }

        public IPEndPoint Socks5EndPoint
        {
            get { return _Socks5EP; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _Socks5EP = value;
            }
        }

        public TorProxyType ProxyType
        {
            get { return _proxyType; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _proxyType = value;
            }
        }

        public string ProxyHost
        {
            get { return _proxyHost; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _proxyHost = value;
            }
        }

        public int ProxyPort
        {
            get { return _proxyPort; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _proxyPort = value;
            }
        }

        public NetworkCredential ProxyCredential
        {
            get { return _proxyCredential; }
            set
            {
                if (_process != null)
                    throw new InvalidOperationException("Tor is already running.");

                _proxyCredential = value;
            }
        }

        #endregion
    }
}
