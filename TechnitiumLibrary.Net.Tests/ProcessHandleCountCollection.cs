using Xunit;

namespace TechnitiumLibrary.Net.Tests
{
    // Tests that assert on the process-wide handle count must not overlap other tests, which open and close sockets of their own.
    [CollectionDefinition(Name, DisableParallelization = true)]
    public sealed class ProcessHandleCountCollection
    {
        public const string Name = "ProcessHandleCount";
    }
}
