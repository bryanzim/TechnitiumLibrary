/*
Technitium Library
Copyright (C) 2025  Shreyas Zare (shreyas@technitium.com)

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
using System.Threading;
using System.Threading.Tasks;

namespace TechnitiumLibrary
{
    public static class TaskExtensions
    {
        /// <summary>
        /// Converts a timeout to the whole milliseconds that <see cref="TimeoutAsync(Func{CancellationToken, Task}, int, CancellationToken)"/> accepts.
        /// Convert.ToInt32(timeout.TotalMilliseconds) throws OverflowException above about 24.8 days and rounds a positive sub-millisecond timeout down to zero (no timeout).
        /// </summary>
        /// <returns>0 for a zero or negative timeout, at least 1 for a positive one, and <see cref="int.MaxValue"/> for anything longer.</returns>
        public static int ToTimeoutMilliseconds(TimeSpan timeout)
        {
            if (timeout <= TimeSpan.Zero)
                return 0;

            double milliseconds = Math.Ceiling(timeout.TotalMilliseconds);
            if (milliseconds >= int.MaxValue)
                return int.MaxValue;

            return (int)milliseconds;
        }

        public static async Task TimeoutAsync(Func<CancellationToken, Task> func, int timeout, CancellationToken cancellationToken = default)
        {
            using CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource();
            await using CancellationTokenRegistration r = cancellationToken.Register(timeoutCancellationTokenSource.Cancel);

            Task task = func(timeoutCancellationTokenSource.Token);

            if ((await Task.WhenAny(task, Task.Delay(timeout, timeoutCancellationTokenSource.Token)) != task) && (task.Status != TaskStatus.RanToCompletion))
            {
                try
                {
                    timeoutCancellationTokenSource.Cancel(); //to stop running task
                    await task;
                }
                catch
                {
                    //the abandoned task may fail with any exception (ObjectDisposedException, IOException, SocketException, ...) once it is cancelled; it is observed here and must not replace the timeout result
                }

                cancellationToken.ThrowIfCancellationRequested();
                throw new TimeoutException();
            }

            timeoutCancellationTokenSource.Cancel(); //to stop delay task

            await task; //await again for any exception to be rethrown
        }

        public static async Task<T> TimeoutAsync<T>(Func<CancellationToken, Task<T>> func, int timeout, CancellationToken cancellationToken = default)
        {
            using CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource();
            await using CancellationTokenRegistration r = cancellationToken.Register(timeoutCancellationTokenSource.Cancel);

            Task<T> task = func(timeoutCancellationTokenSource.Token);

            if ((await Task.WhenAny(task, Task.Delay(timeout, timeoutCancellationTokenSource.Token)) != task) && (task.Status != TaskStatus.RanToCompletion))
            {
                try
                {
                    timeoutCancellationTokenSource.Cancel(); //to stop running task
                    await task;
                }
                catch
                {
                    //the abandoned task may fail with any exception (ObjectDisposedException, IOException, SocketException, ...) once it is cancelled; it is observed here and must not replace the timeout result
                }

                cancellationToken.ThrowIfCancellationRequested();
                throw new TimeoutException();
            }

            timeoutCancellationTokenSource.Cancel(); //to stop delay task

            return await task; //await again for any exception to be rethrown
        }

        public static void Sync(this Task task)
        {
            task.ConfigureAwait(false).GetAwaiter().GetResult();
        }

        public static T Sync<T>(this Task<T> task)
        {
            return task.ConfigureAwait(false).GetAwaiter().GetResult();
        }

        public static void Sync(this ValueTask task)
        {
            task.ConfigureAwait(false).GetAwaiter().GetResult();
        }

        public static T Sync<T>(this ValueTask<T> task)
        {
            return task.ConfigureAwait(false).GetAwaiter().GetResult();
        }
    }
}
