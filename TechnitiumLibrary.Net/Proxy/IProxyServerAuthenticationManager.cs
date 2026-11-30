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

using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary.Net.Proxy
{
    public interface IProxyServerAuthenticationManager
    {
        bool Authenticate(string username, string password);

        // clientAddress lets an implementation throttle or lock out guessing per source; existing managers keep the two-argument behaviour via this default.
        bool Authenticate(string username, string password, IPAddress? clientAddress)
        {
            return Authenticate(username, password);
        }

        // Async form so throttling can await without Thread.Sleep on the proxy session's thread-pool thread.
        Task<bool> AuthenticateAsync(string username, string password, IPAddress? clientAddress, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(Authenticate(username, password, clientAddress));
        }
    }
}
