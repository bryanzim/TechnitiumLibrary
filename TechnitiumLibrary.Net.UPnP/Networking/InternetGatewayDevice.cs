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
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using TechnitiumLibrary.Net;

namespace TechnitiumLibrary.Net.UPnP.Networking
{
    public class InternetGatewayDevice
    {
        #region variables

        private readonly static IPEndPoint uPnPMulticastEP = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
        private readonly static byte[] uPnPRequest = Encoding.ASCII.GetBytes("M-SEARCH * HTTP/1.1\r\n" +
                                                                "HOST: 239.255.255.250:1900\r\n" +
                                                                "ST:upnp:rootdevice\r\n" +
                                                                "MAN:\"ssdp:discover\"\r\n" +
                                                                "MX:3\r\n\r\n");

        readonly static HttpClient _httpClient = CreateHttpClient();

        internal const int MaxResponseLength = 2 * 1024 * 1024;
        internal const int ResponseBodyTimeoutMilliseconds = 30000;

        readonly IPAddress _deviceIP;
        readonly IPAddress _localIP;
        readonly Uri _controlUrlWanIP;
        readonly Uri _controlUrlWanPPP;

        #endregion

        #region constructor

        private InternetGatewayDevice(IPAddress deviceIP, IPAddress localIP, Uri controlUrlWanIP, Uri controlUrlWanPPP)
        {
            _deviceIP = deviceIP;
            _localIP = localIP;
            _controlUrlWanIP = controlUrlWanIP;
            _controlUrlWanPPP = controlUrlWanPPP;
        }

        #endregion

        #region public static

        internal const int DiscoverOverallTimeoutMilliseconds = 30000;

        public static InternetGatewayDevice[] Discover(IPAddress localIP, IPAddress expectedDeviceIP = null, int timeout = 2000, int maxTries = 3)
        {
            Dictionary<IPAddress, InternetGatewayDevice> devices = new Dictionary<IPAddress, InternetGatewayDevice>();
            Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            long deadlineTicks = Environment.TickCount64 + DiscoverOverallTimeoutMilliseconds;

            // Cancels the description fetches at the same deadline as the receive loop, so a slow device cannot extend Discover.
            using CancellationTokenSource deadline = new CancellationTokenSource(DiscoverOverallTimeoutMilliseconds);
            int ignoredReceiveErrors = 0;

            try
            {
                socket.Bind(new IPEndPoint(localIP, 0));
                socket.ReceiveTimeout = timeout;
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(uPnPMulticastEP.Address, localIP));
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1);

                EndPoint remoteEP = new IPEndPoint(IPAddress.Any, 0);
                byte[] buffer = new byte[8 * 1024];
                int bytesRecv;

                for (int i = 0; i < maxTries; i++)
                {
                    if (Environment.TickCount64 >= deadlineTicks)
                        break;

                    //send request
                    socket.SendTo(uPnPRequest, uPnPMulticastEP);

                    //read all responses
                    while (true)
                    {
                        if (Environment.TickCount64 >= deadlineTicks)
                            break;

                        try
                        {
                            bytesRecv = socket.ReceiveFrom(buffer, 0, buffer.Length, SocketFlags.None, ref remoteEP);
                            if (bytesRecv < 1)
                                break;

                            //parse response
                            Uri descriptionUri = null;
                            bool isRootDevice = false;

                            using (StreamReader sR = new StreamReader(new MemoryStream(buffer, 0, bytesRecv, false)))
                            {
                                while (true)
                                {
                                    string tmp = sR.ReadLine();
                                    if (tmp == null)
                                        break;

                                    if (tmp.StartsWith("location:", StringComparison.OrdinalIgnoreCase))
                                        descriptionUri = new Uri(tmp.Substring(9).Trim());
                                    else if (tmp.StartsWith("st:", StringComparison.OrdinalIgnoreCase))
                                        isRootDevice = tmp.Substring(3).Trim().Equals("upnp:rootdevice", StringComparison.OrdinalIgnoreCase);
                                }
                            }

                            if (isRootDevice && (descriptionUri != null))
                            {
                                IPAddress deviceIP = (remoteEP as IPEndPoint).Address;

                                // Fail closed: only fetch Location when its host is the SSDP sender.
                                if (!IsTrustedDeviceUri(descriptionUri, deviceIP, localIP, expectedDeviceIP))
                                    continue;

                                // A specific device was requested: do not fetch descriptions from any other sender.
                                if ((expectedDeviceIP is not null) && !deviceIP.Equals(expectedDeviceIP))
                                    continue;

                                // Skip description fetch when this sender was already accepted.
                                if ((expectedDeviceIP is null) && devices.ContainsKey(deviceIP))
                                    continue;

                                if (Environment.TickCount64 >= deadlineTicks)
                                    break;

                                //find service URL
                                XmlDocument desc;

                                using (UpnpResponse descResponse = Send(HttpMethod.Get, descriptionUri, null, null, null, deadline.Token))
                                {
                                    if (descResponse.StatusCode != 200)
                                        throw new InternetGatewayDeviceException("UPnP device returned an HTTP error: (" + descResponse.StatusCode + ") " + SanitizeHttpStatusText(descResponse.StatusDescription));

                                    desc = LoadXmlDocument(descResponse.GetResponseStream());
                                }

                                XmlNamespaceManager nsMgr = new XmlNamespaceManager(desc.NameTable);
                                nsMgr.AddNamespace("tns", "urn:schemas-upnp-org:device-1-0");

                                XmlNode typen = desc.SelectSingleNode("//tns:device/tns:deviceType/text()", nsMgr);
                                if ((typen != null) && typen.Value.Contains("InternetGatewayDevice"))
                                {
                                    Uri controlUrlWanIP = null;
                                    Uri controlUrlWanPPP = null;
                                    XmlNode node;

                                    node = desc.SelectSingleNode("//tns:service[tns:serviceType=\"urn:schemas-upnp-org:service:WANIPConnection:1\"]/tns:controlURL/text()", nsMgr);
                                    if (node != null)
                                        controlUrlWanIP = TryCreateTrustedControlUri(descriptionUri, node.Value, deviceIP, localIP, expectedDeviceIP);

                                    node = desc.SelectSingleNode("//tns:service[tns:serviceType=\"urn:schemas-upnp-org:service:WANPPPConnection:1\"]/tns:controlURL/text()", nsMgr);
                                    if (node != null)
                                        controlUrlWanPPP = TryCreateTrustedControlUri(descriptionUri, node.Value, deviceIP, localIP, expectedDeviceIP);

                                    if ((controlUrlWanIP != null) || (controlUrlWanPPP != null))
                                    {
                                        if (deviceIP.Equals(expectedDeviceIP))
                                            return new InternetGatewayDevice[] { new InternetGatewayDevice(deviceIP, localIP, controlUrlWanIP, controlUrlWanPPP) };

                                        if (!devices.ContainsKey(deviceIP))
                                            devices.Add(deviceIP, new InternetGatewayDevice(deviceIP, localIP, controlUrlWanIP, controlUrlWanPPP));
                                    }
                                }
                            }
                        }
                        catch (SocketException ex) when (IsIgnorableReceiveError(ex.SocketErrorCode) && (++ignoredReceiveErrors <= MaxIgnoredReceiveErrors))
                        {
                            // An oversized datagram or an ICMP port-unreachable for the multicast send must not end discovery; keep reading.
                            continue;
                        }
                        catch (SocketException)
                        {
                            break;
                        }
                        catch
                        {
                            //ignore other errors
                        }
                    }
                }
            }
            finally
            {
                socket.Close();
            }

            if (devices.Count > 0)
            {
                InternetGatewayDevice[] igDevices = new InternetGatewayDevice[devices.Count];
                devices.Values.CopyTo(igDevices, 0);

                // Prefer the OS default gateway when the caller did not name a specific device.
                if (expectedDeviceIP is null)
                    PreferDefaultGateway(igDevices, localIP);

                return igDevices;
            }

            return Array.Empty<InternetGatewayDevice>();
        }

        internal static void PreferDefaultGateway(InternetGatewayDevice[] devices, IPAddress localIP, IPAddress preferredGateway = null)
        {
            if ((devices is null) || (devices.Length < 2))
                return;

            IPAddress preferred = preferredGateway ?? TryGetDefaultGatewayAddress(localIP);
            if (preferred is null)
                return;

            int preferredIndex = -1;
            for (int i = 0; i < devices.Length; i++)
            {
                if (devices[i].DeviceIP.Equals(preferred))
                {
                    preferredIndex = i;
                    break;
                }
            }

            if (preferredIndex <= 0)
                return;

            InternetGatewayDevice first = devices[0];
            devices[0] = devices[preferredIndex];
            devices[preferredIndex] = first;
        }

        internal static IPAddress TryGetDefaultGatewayAddress(IPAddress localIP)
        {
            if (localIP is null)
                return null;

            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface networkInterface in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (networkInterface.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up)
                        continue;

                    System.Net.NetworkInformation.IPInterfaceProperties properties = networkInterface.GetIPProperties();
                    bool hasLocal = false;
                    foreach (System.Net.NetworkInformation.UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                    {
                        if (unicast.Address.Equals(localIP))
                        {
                            hasLocal = true;
                            break;
                        }
                    }

                    if (!hasLocal)
                        continue;

                    foreach (System.Net.NetworkInformation.GatewayIPAddressInformation gateway in properties.GatewayAddresses)
                    {
                        if ((gateway.Address is not null) && (gateway.Address.AddressFamily == localIP.AddressFamily) && IsUsableUnicast(gateway.Address))
                            return gateway.Address;
                    }
                }
            }
            catch
            {
                // Interface enumeration is best effort.
            }

            return null;
        }

        #endregion

        #region private

        internal const int MaxIgnoredReceiveErrors = 64;

        internal static bool IsIgnorableReceiveError(SocketError error)
        {
            return (error == SocketError.MessageSize) || (error == SocketError.ConnectionReset);
        }

        internal static string DescriptionOrEmpty(string value)
        {
            return value ?? "";
        }

        // A device may omit a required SOAP element; report that as a protocol error instead of a NullReferenceException.
        internal static string RequireNodeValue(XmlNode node, string elementName)
        {
            if ((node is null) || (node.Value is null))
                throw new InternetGatewayDeviceException("UPnP device response is missing the " + elementName + " value.");

            return node.Value;
        }

        internal static int ParseInt32Node(XmlNode node, string elementName)
        {
            string value = RequireNodeValue(node, elementName);

            if (!int.TryParse(value.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int result))
                throw new InternetGatewayDeviceException("UPnP device response has an invalid " + elementName + " value.");

            return result;
        }

        internal static IPAddress ParseExternalAddress(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                throw new InternetGatewayDeviceException("UPnP device did not return an external IP address.");

            IPAddress address = ParseIPAddress(value, "NewExternalIPAddress");
            if (NetUtilities.IsPrivateIP(address) || IPAddress.IsLoopback(address))
                throw new InternetGatewayDeviceException("UPnP device returned a non-public external IP address.");

            return address;
        }

        internal static string SanitizeHttpStatusText(string statusDescription)
        {
            if (string.IsNullOrEmpty(statusDescription))
                return string.Empty;

            Span<char> buffer = stackalloc char[Math.Min(statusDescription.Length, 120)];
            int n = 0;
            foreach (char c in statusDescription)
            {
                if (n >= buffer.Length)
                    break;

                if ((c < 32) || (c == 127))
                    continue;

                buffer[n++] = c;
            }

            return new string(buffer.Slice(0, n));
        }

        internal static IPAddress ParseIPAddress(string value, string elementName)
        {
            if ((value is null) || !TryParseStrictIPAddress(value.Trim(), out IPAddress address))
                throw new InternetGatewayDeviceException("UPnP device response has an invalid " + elementName + " value.");

            return address;
        }

        // IPAddress.TryParse accepts inet_aton shorthand ("127.1", "2130706433", "0x7f.1", octal "0177.0.0.1"), bracketed IPv6 and scope ids.
        // A device-supplied address is used to pick forwarding targets, so only canonical dotted-quad IPv4 or plain IPv6 text is accepted.
        internal static bool TryParseStrictIPAddress(string value, out IPAddress address)
        {
            address = null;

            if (string.IsNullOrEmpty(value))
                return false;

            if (value.IndexOf(':') >= 0)
            {
                foreach (char c in value)
                {
                    bool ok = ((c >= '0') && (c <= '9')) || ((c >= 'a') && (c <= 'f')) || ((c >= 'A') && (c <= 'F')) || (c == ':') || (c == '.');
                    if (!ok)
                        return false;
                }

                if (!IPAddress.TryParse(value, out IPAddress parsed) || (parsed.AddressFamily != AddressFamily.InterNetworkV6))
                    return false;

                address = parsed;
                return true;
            }

            string[] parts = value.Split('.');
            if (parts.Length != 4)
                return false;

            byte[] bytes = new byte[4];

            for (int i = 0; i < 4; i++)
            {
                // digits only, and no leading zeros that inet_aton-style parsers read as octal
                if ((parts[i].Length > 1) && (parts[i][0] == '0'))
                    return false;

                if (!byte.TryParse(parts[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out bytes[i]))
                    return false;
            }

            address = new IPAddress(bytes);
            return true;
        }

        internal static IPAddress ParseIPAddressNode(XmlNode node, string elementName)
        {
            return ParseIPAddress(RequireNodeValue(node, elementName), elementName);
        }

        internal static ProtocolType ParseProtocolNode(XmlNode node, string elementName)
        {
            string value = RequireNodeValue(node, elementName).Trim();

            if (!Enum.TryParse(value, true, out ProtocolType protocol) || !Enum.IsDefined(protocol))
                throw new InternetGatewayDeviceException("UPnP device response has an invalid " + elementName + " value.");

            return protocol;
        }

        internal enum PortForwardDecision
        {
            Keep = 0,
            Refuse = 1,
            Replace = 2
        }

        internal static PortForwardDecision DecidePortForward(bool mappingExists, bool sameTarget, bool enabled, int existingLease, uint requestedLease, bool force)
        {
            if (!mappingExists)
                return PortForwardDecision.Replace;

            // A requested permanent lease replaces a mapping that still has an expiry.
            if (sameTarget && enabled && (requestedLease == 0) && (existingLease == 0))
                return PortForwardDecision.Keep;

            if (!sameTarget && !force)
                return PortForwardDecision.Refuse;

            return PortForwardDecision.Replace;
        }

        internal static bool ParseBoolean(string value)
        {
            if (value == null)
                throw new InternetGatewayDeviceException("UPnP boolean is missing.");

            switch (value.Trim().ToLowerInvariant())
            {
                case "1":
                case "true":
                case "yes":
                    return true;

                case "0":
                case "false":
                case "no":
                    return false;

                default:
                    throw new InternetGatewayDeviceException("UPnP boolean is invalid: " + value);
            }
        }

        internal static HttpClientHandler CreateHandler()
        {
            return new HttpClientHandler()
            {
                AllowAutoRedirect = false,
                UseProxy = false // LAN device traffic must not leave via a system/environment proxy
            };
        }

        internal static HttpClient CreateHttpClient(HttpMessageHandler handler = null)
        {
            HttpClient client = (handler == null) ? new HttpClient(CreateHandler()) : new HttpClient(handler, disposeHandler: false);
            client.MaxResponseContentBufferSize = MaxResponseLength;
            client.Timeout = TimeSpan.FromSeconds(15);
            return client;
        }

        internal const int MaxXmlDepth = 64;

        // UPnP description and SOAP XML must not expand DTDs (billion laughs from a LAN device).
        internal static XmlDocument LoadXmlDocument(Stream stream)
        {
            if (stream is null)
                throw new ArgumentNullException(nameof(stream));

            MemoryStream buffer;
            bool disposeBuffer = false;
            if ((stream is MemoryStream memoryStream) && memoryStream.CanSeek)
            {
                buffer = memoryStream;
            }
            else
            {
                buffer = new MemoryStream();
                disposeBuffer = true;
                stream.CopyTo(buffer);
                buffer.Position = 0;
            }

            try
            {
                XmlReaderSettings settings = new XmlReaderSettings();
                settings.DtdProcessing = DtdProcessing.Prohibit;
                settings.XmlResolver = null;
                settings.MaxCharactersFromEntities = 0;

                long start = buffer.Position;
                using (XmlReader depthReader = XmlReader.Create(buffer, settings))
                {
                    while (depthReader.Read())
                    {
                        if (depthReader.Depth > MaxXmlDepth)
                            throw new InternetGatewayDeviceException("UPnP XML nesting depth exceeds the allowed maximum.");
                    }
                }

                buffer.Position = start;
                using (XmlReader loadReader = XmlReader.Create(buffer, settings))
                {
                    XmlDocument document = new XmlDocument();
                    document.Load(loadReader);
                    return document;
                }
            }
            finally
            {
                if (disposeBuffer)
                    buffer.Dispose();
            }
        }

        // Prefer direct text children over InnerText so a hostile deep tree cannot recurse the stack.
        internal static string ReadXmlNodeText(XmlNode node)
        {
            if (node is null)
                return "";

            if (!node.HasChildNodes)
                return node.Value ?? "";

            StringBuilder text = new StringBuilder();
            foreach (XmlNode child in node.ChildNodes)
            {
                if ((child.NodeType == XmlNodeType.Text) || (child.NodeType == XmlNodeType.CDATA))
                    text.Append(child.Value);
            }

            return text.ToString();
        }

        internal static bool IsTrustedDeviceUri(Uri uri, IPAddress deviceIP)
        {
            return IsTrustedDeviceUri(uri, deviceIP, null, null);
        }

        internal static bool IsTrustedDeviceUri(Uri uri, IPAddress deviceIP, IPAddress localIP, IPAddress expectedDeviceIP)
        {
            if ((uri is null) || (deviceIP is null) || !uri.IsAbsoluteUri)
                return false;

            if ((uri.Scheme != Uri.UriSchemeHttp) && (uri.Scheme != Uri.UriSchemeHttps))
                return false;

            // Only accept SSDP responders on RFC1918/link-local space (or the explicitly expected device); loopback is refused unless the test seam is enabled.
            if (!IsTrustedSsdpSender(deviceIP, localIP, expectedDeviceIP))
                return false;

            if (!IPAddress.TryParse(uri.Host, out IPAddress hostIP))
                return false;

            return hostIP.Equals(deviceIP);
        }

        // Test seam only (internal; visible to the test assembly through InternalsVisibleTo). Production never sets it, so a local process cannot pose as the gateway.
        internal static volatile bool AllowLoopbackSsdpSender;

        internal static bool IsTrustedSsdpSender(IPAddress deviceIP)
        {
            if (deviceIP is null)
                return false;

            if (IPAddress.IsLoopback(deviceIP))
                return AllowLoopbackSsdpSender;

            if (deviceIP.IsIPv4MappedToIPv6)
                deviceIP = deviceIP.MapToIPv4();

            switch (deviceIP.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    byte[] ip = deviceIP.GetAddressBytes();

                    // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
                    if (ip[0] == 10)
                        return true;

                    if ((ip[0] == 172) && ((ip[1] & 0xF0) == 16))
                        return true;

                    if ((ip[0] == 192) && (ip[1] == 168))
                        return true;

                    // 169.254.0.0/16 link-local
                    return (ip[0] == 169) && (ip[1] == 254);

                case AddressFamily.InterNetworkV6:
                    return deviceIP.IsIPv6LinkLocal;

                default:
                    return false;
            }
        }

        // Besides the RFC1918/link-local set, an explicitly requested device address is trusted even on other unicast space (e.g. CGNAT),
        // while this host's own addresses are never accepted as a gateway so a local process cannot answer for it.
        internal static bool IsTrustedSsdpSender(IPAddress deviceIP, IPAddress localIP, IPAddress expectedDeviceIP)
        {
            if (deviceIP is null)
                return false;

            // Loopback is only ever accepted through the test seam, and is by definition an own-interface address.
            if (IPAddress.IsLoopback(deviceIP))
                return AllowLoopbackSsdpSender;

            if (IsTrustedSsdpSender(deviceIP))
                return !IsOwnInterfaceAddress(deviceIP, localIP) || deviceIP.Equals(expectedDeviceIP);

            if (expectedDeviceIP is null)
                return false;

            if (IPAddress.IsLoopback(deviceIP) || !deviceIP.Equals(expectedDeviceIP))
                return false;

            return IsUsableUnicast(deviceIP);
        }

        static bool IsUsableUnicast(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] ip = address.GetAddressBytes();

                // 0.0.0.0/8, multicast 224.0.0.0/4, reserved 240.0.0.0/4 (includes broadcast)
                return (ip[0] != 0) && (ip[0] < 224);
            }

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                return !address.Equals(IPAddress.IPv6Any) && !address.IsIPv6Multicast;

            return false;
        }

        internal static bool IsOwnInterfaceAddress(IPAddress address, IPAddress localIP)
        {
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            if ((localIP is not null) && address.Equals(localIP))
                return true;

            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface networkInterface in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (System.Net.NetworkInformation.UnicastIPAddressInformation unicast in networkInterface.GetIPProperties().UnicastAddresses)
                    {
                        if (address.Equals(unicast.Address))
                            return true;
                    }
                }
            }
            catch
            {
                // Interface enumeration is best effort; the localIP comparison above still applies.
            }

            return false;
        }

        static Uri TryCreateTrustedControlUri(Uri descriptionUri, string controlUrl, IPAddress deviceIP, IPAddress localIP, IPAddress expectedDeviceIP)
        {
            if (string.IsNullOrWhiteSpace(controlUrl))
                return null;

            Uri controlUri;
            if (Uri.TryCreate(controlUrl, UriKind.Absolute, out Uri absoluteUri))
                controlUri = absoluteUri;
            else
                controlUri = new Uri(descriptionUri, controlUrl);

            if (!IsTrustedDeviceUri(controlUri, deviceIP, localIP, expectedDeviceIP))
                return null;

            return controlUri;
        }

        static string XmlEscape(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "";

            return value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&apos;");
        }

        private UpnpResponse SOAPRequest(string SOAP, string functionName)
        {
            return SOAPRequestWithFallback(_controlUrlWanPPP, _controlUrlWanIP, SOAP, functionName, SOAPRequest);
        }

        // UPnP error codes where the device gave a definitive answer about the requested entry; trying the other WAN service cannot improve on it.
        internal static bool IsDefinitiveErrorCode(int errorCode)
        {
            return (errorCode == 713) || (errorCode == 714);
        }

        internal static UpnpResponse SOAPRequestWithFallback(Uri controlUrlWanPPP, Uri controlUrlWanIP, string SOAP, string functionName, Func<Uri, string, string, string, UpnpResponse> request)
        {
            InternetGatewayDeviceException exPPP = null;

            if (controlUrlWanPPP != null)
            {
                try
                {
                    return request(controlUrlWanPPP, SOAP, functionName, "WANPPPConnection");
                }
                catch (InternetGatewayDeviceException ex)
                {
                    if (IsDefinitiveErrorCode(ex.ErrorCode))
                        throw; //do not fall through to the other service after a definitive answer

                    exPPP = ex;
                }
            }

            if (controlUrlWanIP != null)
            {
                try
                {
                    return request(controlUrlWanIP, SOAP.Replace("service:WANPPPConnection:1", "service:WANIPConnection:1"), functionName, "WANIPConnection");
                }
                catch (InternetGatewayDeviceException ex)
                {
                    // keep the device error code so callers can still react to it (e.g. 713/714)
                    int errorCode = ex.ErrorCode;

                    if ((errorCode == 0) && (exPPP != null))
                        errorCode = exPPP.ErrorCode;

                    throw new InternetGatewayDeviceException(errorCode, "Server returned an error.", exPPP ?? ex);
                }
            }

            if (exPPP != null)
                throw exPPP;

            throw new InternetGatewayDeviceException("No control URL available to make UPnP SOAP request.");
        }

        private static UpnpResponse SOAPRequest(Uri controlURL, string SOAP, string functionName, string WANService)
        {
            string request = "<?xml version=\"1.0\"?>\r\n" +
                            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n" +
                            "<s:Body>\r\n" +
                            SOAP + "\r\n" +
                            "</s:Body>\r\n" +
                            "</s:Envelope>";

            byte[] buffer = Encoding.ASCII.GetBytes(request);
            UpnpResponse response = Send(HttpMethod.Post, controlURL, buffer, "text/xml; charset=\"utf-8\"", "\"urn:schemas-upnp-org:service:" + WANService + ":1#" + functionName + "\"");

            try
            {
            int statusCode = (int)response.StatusCode;

            switch (statusCode)
            {
                case 401:
                case 402:
                case 404:
                case 501:
                    throw new InternetGatewayDeviceException("UPnP device returned an HTTP error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));

                case 500:
                    try
                    {
                        XmlDocument xResp = LoadXmlDocument(response.GetResponseStream());

                        XmlNamespaceManager nsMgr = new XmlNamespaceManager(xResp.NameTable);
                        nsMgr.AddNamespace("s", "http://schemas.xmlsoap.org/soap/envelope/");

                        XmlNode nodeFaultDetail = xResp.SelectSingleNode("//s:Envelope/s:Body/s:Fault/detail", nsMgr);

                        if (nodeFaultDetail != null)
                        {
                            XmlNode nodeDetailItem = nodeFaultDetail.FirstChild;

                            if (nodeDetailItem != null)
                            {
                                int errorCode = -1;
                                string errorDescription = "unknown";

                                foreach (XmlNode nodeChild in nodeDetailItem.ChildNodes)
                                {
                                    switch (nodeChild.LocalName)
                                    {
                                        case "errorCode":
                                            if (!int.TryParse(ReadXmlNodeText(nodeChild).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out errorCode))
                                                errorCode = -1;
                                            break;

                                        case "errorDescription":
                                            errorDescription = ReadXmlNodeText(nodeChild);
                                            break;
                                    }
                                }

                                throw new InternetGatewayDeviceException(errorCode, "UPnP device returned an error: (" + errorCode + ") " + errorDescription);
                            }
                        }
                    }
                    catch (InternetGatewayDeviceException)
                    {
                        throw;
                    }
                    catch
                    {
                        //ignore any response xml parsing errors
                    }

                    //throw generic error
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") Internal Server Error.");

                default:
                    return response;
            }
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        #endregion

        #region public

        public void AddPortMapping(ProtocolType protocol, int externalPort, IPEndPoint internalEP, string description, bool enabled = true, uint leaseDuration = 0)
        {
            string SOAP = "<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\">" +
                                "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + externalPort + "</NewExternalPort><NewProtocol>" + protocol.ToString().ToUpper() + "</NewProtocol>" +
                                "<NewInternalPort>" + internalEP.Port + "</NewInternalPort><NewInternalClient>" + internalEP.Address.ToString() + "</NewInternalClient>" +
                                "<NewEnabled>" + (enabled ? "1" : "0") + "</NewEnabled><NewPortMappingDescription>" + XmlEscape(description) + "</NewPortMappingDescription>" +
                                "<NewLeaseDuration>" + leaseDuration + "</NewLeaseDuration>" +
                           "</u:AddPortMapping>";

            using UpnpResponse response = SOAPRequest(SOAP, "AddPortMapping");

            int statusCode = Convert.ToInt32(response.StatusCode);

            switch (statusCode)
            {
                case 200: //success
                    break;

                case 715:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") The source IP address cannot be wild-carded.");

                case 716:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") The external port cannot be wild-carded.");

                case 718:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") The port mapping entry specified conflicts with a mapping assigned previously to another client.");

                case 724:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") Internal and External port values must be the same.");

                case 725:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") The NAT implementation only supports permanent lease times on port mappings.");

                case 726:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") RemoteHost must be a wildcard and cannot be a specific IP address or DNS name.");

                case 727:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") ExternalPort must be a wildcard and cannot be a specific port value.");

                default:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));
            }
        }

        public void DeletePortMapping(ProtocolType protocol, int externalPort)
        {
            string SOAP = "<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\">" +
                                "<NewRemoteHost></NewRemoteHost>" +
                                "<NewExternalPort>" + externalPort + "</NewExternalPort>" +
                                "<NewProtocol>" + protocol.ToString().ToUpper() + "</NewProtocol>" +
                          "</u:DeletePortMapping>";

            using UpnpResponse response = SOAPRequest(SOAP, "DeletePortMapping");

            int statusCode = Convert.ToInt32(response.StatusCode);

            switch (statusCode)
            {
                case 200: //success
                    break;

                case 714:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") The specified value does not exists in the array.");

                default:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));
            }
        }

        public IPAddress GetExternalIPAddress()
        {
            string SOAP = "<u:GetExternalIPAddress xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\"></u:GetExternalIPAddress>";

            using UpnpResponse response = SOAPRequest(SOAP, "GetExternalIPAddress");

            int statusCode = Convert.ToInt32(response.StatusCode);

            switch (statusCode)
            {
                case 200:
                    //success
                    XmlDocument xResp = LoadXmlDocument(response.GetResponseStream());

                    XmlNamespaceManager nsMgr = new XmlNamespaceManager(xResp.NameTable);
                    XmlNode node = xResp.SelectSingleNode("//NewExternalIPAddress/text()", nsMgr);

                    return ParseExternalAddress(node == null ? null : node.Value);

                default:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));
            }
        }

        public PortMappingEntry GetSpecificPortMappingEntry(ProtocolType protocol, int externalPort)
        {
            string SOAP = "<u:GetSpecificPortMappingEntry xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\">" +
                                "<NewRemoteHost></NewRemoteHost>" +
                                "<NewExternalPort>" + externalPort + "</NewExternalPort>" +
                                "<NewProtocol>" + protocol.ToString().ToUpper() + "</NewProtocol>" +
                           "</u:GetSpecificPortMappingEntry>";

            UpnpResponse response;

            try
            {
                response = SOAPRequest(SOAP, "GetSpecificPortMappingEntry");
            }
            catch (InternetGatewayDeviceException ex)
            {
                switch (ex.ErrorCode)
                {
                    case 714:
                        //The specified value does not exists in the array
                        return null;

                    default:
                        throw;
                }
            }

            using (response)
            {
            int statusCode = Convert.ToInt32(response.StatusCode);

            switch (statusCode)
            {
                case 200:
                    //success
                    XmlDocument xResp = LoadXmlDocument(response.GetResponseStream());

                    XmlNamespaceManager nsMgr = new XmlNamespaceManager(xResp.NameTable);

                    XmlNode node1 = xResp.SelectSingleNode("//NewInternalPort/text()", nsMgr);
                    XmlNode node2 = xResp.SelectSingleNode("//NewInternalClient/text()", nsMgr);
                    XmlNode node3 = xResp.SelectSingleNode("//NewEnabled/text()", nsMgr);
                    XmlNode node4 = xResp.SelectSingleNode("//NewPortMappingDescription/text()", nsMgr);
                    XmlNode node5 = xResp.SelectSingleNode("//NewLeaseDuration/text()", nsMgr);

                    return new PortMappingEntry(ParseInt32Node(node1, "NewInternalPort"), ParseIPAddressNode(node2, "NewInternalClient"), ParseBoolean(RequireNodeValue(node3, "NewEnabled")), DescriptionOrEmpty(node4 == null ? null : node4.Value), ParseInt32Node(node5, "NewLeaseDuration"));

                case 714:
                    //The specified value does not exists in the array
                    return null;

                default:
                    throw new InternetGatewayDeviceException(statusCode, "UPnP device returned an error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));
            }
            }
        }

        public GenericPortMappingEntry GetGenericPortMappingEntry(int portMappingIndex)
        {
            string SOAP = "<u:GetGenericPortMappingEntry xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\">" +
                                "<NewPortMappingIndex>" + portMappingIndex + "</NewPortMappingIndex>" +
                          "</u:GetGenericPortMappingEntry>";

            UpnpResponse response;

            try
            {
                response = SOAPRequest(SOAP, "GetGenericPortMappingEntry");
            }
            catch (InternetGatewayDeviceException ex)
            {
                switch (ex.ErrorCode)
                {
                    case 713:
                        //The specified array index is out of bound
                        return null;

                    default:
                        throw;
                }
            }

            using (response)
            {
            int statusCode = Convert.ToInt32(response.StatusCode);

            switch (statusCode)
            {
                case 200:
                    //success
                    XmlDocument xResp = LoadXmlDocument(response.GetResponseStream());

                    XmlNamespaceManager nsMgr = new XmlNamespaceManager(xResp.NameTable);
                    XmlNode node1 = xResp.SelectSingleNode("//NewRemoteHost/text()", nsMgr);

                    IPAddress RemoteHost;
                    if ((node1 == null) || string.IsNullOrWhiteSpace(node1.Value))
                        RemoteHost = IPAddress.Any;
                    else
                        RemoteHost = ParseIPAddressNode(node1, "NewRemoteHost");

                    XmlNode node2 = xResp.SelectSingleNode("//NewExternalPort/text()", nsMgr);
                    XmlNode node3 = xResp.SelectSingleNode("//NewProtocol/text()", nsMgr);
                    XmlNode node4 = xResp.SelectSingleNode("//NewInternalPort/text()", nsMgr);
                    XmlNode node5 = xResp.SelectSingleNode("//NewInternalClient/text()", nsMgr);
                    XmlNode node6 = xResp.SelectSingleNode("//NewEnabled/text()", nsMgr);
                    XmlNode node7 = xResp.SelectSingleNode("//NewPortMappingDescription/text()", nsMgr);
                    XmlNode node8 = xResp.SelectSingleNode("//NewLeaseDuration/text()", nsMgr);

                    return new GenericPortMappingEntry(RemoteHost, ParseInt32Node(node2, "NewExternalPort"), ParseProtocolNode(node3, "NewProtocol"), ParseInt32Node(node4, "NewInternalPort"), ParseIPAddressNode(node5, "NewInternalClient"), ParseBoolean(RequireNodeValue(node6, "NewEnabled")), DescriptionOrEmpty(node7 == null ? null : node7.Value), ParseInt32Node(node8, "NewLeaseDuration"));

                case 713:
                    //The specified array index is out of bound
                    return null;

                default:
                    throw new InternetGatewayDeviceException("UPnP device returned an error: (" + statusCode + ") " + SanitizeHttpStatusText(response.StatusDescription));
            }
            }
        }

        public bool ForwardPort(ProtocolType protocol, int externalPort, IPEndPoint internalEP, string description = "", bool force = false, uint leaseDuration = 0)
        {
            PortMappingEntry portMap;

            try
            {
                portMap = GetSpecificPortMappingEntry(protocol, externalPort);
            }
            catch (InternetGatewayDeviceException ex) when (ex.ErrorCode == 714)
            {
                portMap = null;
            }
            catch
            {
                // Lookup failed for a reason other than "not found". Do not overwrite an existing mapping.
                if (!force)
                    return false;

                portMap = null;
            }

            if (portMap != null)
            {
                bool sameTarget = portMap.InternalEP.Equals(internalEP);
                PortForwardDecision decision = DecidePortForward(true, sameTarget, portMap.Enabled, portMap.LeaseDuration, leaseDuration, force);

                if (decision == PortForwardDecision.Keep)
                    return true;

                if (decision == PortForwardDecision.Refuse)
                    return false;

                DeletePortMapping(protocol, externalPort);
            }

            try
            {
                AddPortMapping(protocol, externalPort, internalEP, description, true, leaseDuration);
                return true;
            }
            catch
            {
                return false;
            }
        }

        #endregion

        #region properties

        public IPAddress DeviceIP
        { get { return _deviceIP; } }

        public IPAddress LocalIP
        { get { return _localIP; } }

        #endregion

        internal static void CopyResponseBody(Stream source, Stream destination, int maxLength)
        {
            CopyResponseBody(source, destination, maxLength, ResponseBodyTimeoutMilliseconds, default);
        }

        internal static void CopyResponseBody(Stream source, Stream destination, int maxLength, int readTimeoutMilliseconds, CancellationToken cancellationToken = default)
        {
            if (maxLength < 1)
                throw new ArgumentOutOfRangeException(nameof(maxLength));

            ApplyReadTimeout(source, readTimeoutMilliseconds);

            // HttpClient response streams often report CanTimeout=false, so ReadTimeout is a no-op.
            // Enforce a deadline with ReadAsync + CancellationToken instead.
            using (CancellationTokenSource timeout = CreateBodyReadTimeout(readTimeoutMilliseconds, cancellationToken))
            {
                byte[] buffer = new byte[8192];
                int total = 0;
                int read;

                try
                {
                    while ((read = source.ReadAsync(buffer.AsMemory(0, buffer.Length), timeout.Token).AsTask().GetAwaiter().GetResult()) > 0)
                    {
                        total += read;
                        if (total > maxLength)
                            throw new InternetGatewayDeviceException("UPnP response exceeds the allowed maximum.");

                        destination.Write(buffer, 0, read);
                    }
                }
                catch (OperationCanceledException) when (timeout.IsCancellationRequested)
                {
                    throw new InternetGatewayDeviceException("UPnP response body read timed out.");
                }
            }
        }

        internal static CancellationTokenSource CreateBodyReadTimeout(int readTimeoutMilliseconds, CancellationToken cancellationToken = default)
        {
            CancellationTokenSource source = cancellationToken.CanBeCanceled ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : new CancellationTokenSource();

            if (readTimeoutMilliseconds >= 1)
                source.CancelAfter(readTimeoutMilliseconds);

            return source;
        }

        internal static void ApplyReadTimeout(Stream stream, int readTimeoutMilliseconds)
        {
            if ((stream == null) || (readTimeoutMilliseconds < 1) || !stream.CanTimeout)
                return;

            try
            {
                stream.ReadTimeout = readTimeoutMilliseconds;
            }
            catch (InvalidOperationException)
            { }
        }

        internal static UpnpResponse Send(HttpMethod method, Uri uri, byte[] body, string contentType, string soapAction, CancellationToken cancellationToken = default)
        {
            using (HttpRequestMessage request = new HttpRequestMessage(method, uri))
            {
                request.Headers.ConnectionClose = true;

                if (soapAction != null)
                    request.Headers.TryAddWithoutValidation("SOAPACTION", soapAction);

                if (body != null)
                {
                    request.Content = new ByteArrayContent(body);
                    request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                }

                try
                {
                    using (HttpResponseMessage response = _httpClient.Send(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken))
                    {
                        using (Stream stream = response.Content.ReadAsStream())
                        {
                            using (MemoryStream copy = new MemoryStream())
                            {
                                CopyResponseBody(stream, copy, MaxResponseLength, ResponseBodyTimeoutMilliseconds, cancellationToken);
                                return new UpnpResponse((int)response.StatusCode, response.ReasonPhrase ?? "", copy.ToArray());
                            }
                        }
                    }
                }
                catch (HttpRequestException)
                {
                    throw new InternetGatewayDeviceException("UPnP device did not return a response.");
                }
                catch (OperationCanceledException)
                {
                    throw new InternetGatewayDeviceException("UPnP device did not return a response.");
                }
            }
        }

        internal sealed class UpnpResponse : IDisposable
        {
            readonly MemoryStream _body;

            public UpnpResponse(int statusCode, string statusDescription, byte[] body)
            {
                StatusCode = statusCode;
                StatusDescription = statusDescription;
                _body = new MemoryStream(body, false);
            }

            public int StatusCode
            { get; }

            public string StatusDescription
            { get; }

            public Stream GetResponseStream()
            {
                _body.Position = 0;
                return _body;
            }

            public void Dispose()
            {
                _body.Dispose();
            }
        }
    }
}