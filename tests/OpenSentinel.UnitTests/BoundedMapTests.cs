using OpenSentinel.Core.Collections;

namespace OpenSentinel.UnitTests;

public class BoundedMapTests
{
    [Fact]
    public void Oldest_entry_is_evicted_and_setting_again_renews_it()
    {
        var map = new BoundedMap<int, string>(2);
        Assert.False(map.Set(1, "a", out _));
        Assert.False(map.Set(2, "b", out _));
        Assert.False(map.Set(1, "c", out _));

        Assert.True(map.Set(3, "d", out var evicted));

        Assert.Equal("b", evicted);
        Assert.Equal(2, map.Count);
        Assert.True(map.TryGetValue(1, out var value));
        Assert.Equal("c", value);
        Assert.False(map.TryGetValue(2, out _));
    }

    [Fact]
    public void Removed_entry_frees_its_place()
    {
        var map = new BoundedMap<int, string>(1);
        map.Set(1, "a", out _);

        Assert.True(map.Remove(1, out var removed));
        Assert.False(map.Remove(1, out _));
        Assert.False(map.Set(2, "b", out _));
        Assert.Equal("a", removed);
    }
}
