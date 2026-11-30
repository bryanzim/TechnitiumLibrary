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

using System.Net.Http;
using System.Text;

namespace TechnitiumLibrary.Net.Http
{
    static class HttpHeaderBlock
    {
        internal const int MaxLength = 64 * 1024;

        internal static void EnsureFits(int length)
        {
            if (length > MaxLength)
                throw new HttpRequestException("HTTP header block exceeds the allowed maximum.");
        }

        internal static bool Advance(ref int state, byte value)
        {
            if ((value == 10) && ((state == 1) || (state == 3)))
            {
                state++;
                return state == 4;
            }

            state = value == 13 ? (state == 2 ? 3 : 1) : 0;
            return false;
        }

        internal static bool TryReadLine(byte[] buffer, int count, ref int offset, out string line)
        {
            for (int i = offset; i + 1 < count; i++)
            {
                if ((buffer[i] == 13) && (buffer[i + 1] == 10))
                {
                    line = Encoding.UTF8.GetString(buffer, offset, i - offset);
                    offset = i + 2;
                    return true;
                }
            }

            line = null;
            return false;
        }
    }
}
