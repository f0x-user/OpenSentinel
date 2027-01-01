namespace OpenSentinel.UnitTests;

/// <summary>
/// Testklassen mit Allokationsmessungen laufen ohne andere daneben: Unter Last, vor allem durch die
/// Ansichtstests, schwankt die Zählung der Laufzeitumgebung um einige Kilobyte.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class AllocationTests
{
    public const string Name = "Allokationen";
}
