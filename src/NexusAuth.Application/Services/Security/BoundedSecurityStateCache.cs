namespace NexusAuth.Application.Services.Security;

/// <summary>
/// Process-local, fixed-capacity storage for short-lived security state.
/// Expired entries are reclaimed lazily; active entries are never evicted to
/// make room for another key.
/// </summary>
public sealed class BoundedSecurityStateCache<TValue>
{
    private readonly object sync = new();
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private readonly List<Entry> expirationHeap = [];
    private readonly int capacity;

    public BoundedSecurityStateCache(int capacity)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        this.capacity = capacity;
    }

    public int Capacity => capacity;

    public int Count
    {
        get
        {
            lock (sync)
                return entries.Count;
        }
    }

    /// <summary>
    /// Number of expiration records. Each cached value has exactly one record;
    /// the count is exposed for capacity and sliding-expiration diagnostics.
    /// </summary>
    public int ExpirationIndexCount
    {
        get
        {
            lock (sync)
                return expirationHeap.Count;
        }
    }

    public bool TryGet(
        string key,
        DateTimeOffset now,
        TimeSpan slidingLifetime,
        out TValue? value)
    {
        ValidateKey(key);
        ValidateLifetime(slidingLifetime);

        lock (sync)
        {
            if (!entries.TryGetValue(key, out var entry))
            {
                value = default;
                return false;
            }

            if (IsExpired(entry, now))
            {
                RemoveAt(entry.HeapIndex);
                value = default;
                return false;
            }

            UpdateExpiration(entry, now + slidingLifetime);
            value = entry.Value;
            return true;
        }
    }

    public bool TrySet(string key, TValue value, DateTimeOffset now, TimeSpan lifetime)
    {
        ValidateKey(key);
        ValidateLifetime(lifetime);

        lock (sync)
        {
            if (entries.TryGetValue(key, out var existing))
            {
                if (IsExpired(existing, now))
                {
                    RemoveAt(existing.HeapIndex);
                }
                else
                {
                    existing.Value = value;
                    UpdateExpiration(existing, now + lifetime);
                    return true;
                }
            }

            return TryAddCore(key, value, now, lifetime);
        }
    }

    public bool TryAdd(string key, TValue value, DateTimeOffset now, TimeSpan lifetime)
    {
        ValidateKey(key);
        ValidateLifetime(lifetime);

        lock (sync)
        {
            if (entries.TryGetValue(key, out var existing))
            {
                if (!IsExpired(existing, now))
                    return false;

                RemoveAt(existing.HeapIndex);
            }

            return TryAddCore(key, value, now, lifetime);
        }
    }

    public bool TryRemove(string key, out TValue? value)
    {
        ValidateKey(key);

        lock (sync)
        {
            if (!entries.TryGetValue(key, out var entry))
            {
                value = default;
                return false;
            }

            RemoveAt(entry.HeapIndex);
            value = entry.Value;
            return true;
        }
    }

    private bool TryAddCore(string key, TValue value, DateTimeOffset now, TimeSpan lifetime)
    {
        while (entries.Count >= capacity && expirationHeap.Count > 0
            && IsExpired(expirationHeap[0], now))
        {
            RemoveAt(0);
        }

        if (entries.Count >= capacity)
            return false;

        var entry = new Entry(key, value, now + lifetime);
        entries.Add(key, entry);
        entry.HeapIndex = expirationHeap.Count;
        expirationHeap.Add(entry);
        SiftUp(entry.HeapIndex);
        return true;
    }

    private void UpdateExpiration(Entry entry, DateTimeOffset expiresAt)
    {
        entry.ExpiresAt = expiresAt;
        if (entry.HeapIndex > 0
            && expirationHeap[(entry.HeapIndex - 1) / 2].ExpiresAt > entry.ExpiresAt)
        {
            SiftUp(entry.HeapIndex);
            return;
        }

        SiftDown(entry.HeapIndex);
    }

    private void RemoveAt(int index)
    {
        var removed = expirationHeap[index];
        var lastIndex = expirationHeap.Count - 1;
        var replacement = expirationHeap[lastIndex];
        expirationHeap.RemoveAt(lastIndex);
        entries.Remove(removed.Key);
        removed.HeapIndex = -1;

        if (index == lastIndex)
            return;

        expirationHeap[index] = replacement;
        replacement.HeapIndex = index;
        if (index > 0
            && expirationHeap[(index - 1) / 2].ExpiresAt > replacement.ExpiresAt)
        {
            SiftUp(index);
        }
        else
        {
            SiftDown(index);
        }
    }

    private void SiftUp(int index)
    {
        while (index > 0)
        {
            var parentIndex = (index - 1) / 2;
            if (expirationHeap[parentIndex].ExpiresAt <= expirationHeap[index].ExpiresAt)
                return;

            Swap(parentIndex, index);
            index = parentIndex;
        }
    }

    private void SiftDown(int index)
    {
        while (true)
        {
            var left = (index * 2) + 1;
            if (left >= expirationHeap.Count)
                return;

            var right = left + 1;
            var smallest = right < expirationHeap.Count
                && expirationHeap[right].ExpiresAt < expirationHeap[left].ExpiresAt
                    ? right
                    : left;
            if (expirationHeap[index].ExpiresAt <= expirationHeap[smallest].ExpiresAt)
                return;

            Swap(index, smallest);
            index = smallest;
        }
    }

    private void Swap(int left, int right)
    {
        (expirationHeap[left], expirationHeap[right]) =
            (expirationHeap[right], expirationHeap[left]);
        expirationHeap[left].HeapIndex = left;
        expirationHeap[right].HeapIndex = right;
    }

    private static bool IsExpired(Entry entry, DateTimeOffset now) => entry.ExpiresAt <= now;

    private static void ValidateKey(string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
    }

    private static void ValidateLifetime(TimeSpan lifetime)
    {
        if (lifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "The lifetime must be positive.");
    }

    private sealed class Entry(string key, TValue value, DateTimeOffset expiresAt)
    {
        public string Key { get; } = key;
        public TValue Value { get; set; } = value;
        public DateTimeOffset ExpiresAt { get; set; } = expiresAt;
        public int HeapIndex { get; set; }
    }
}
