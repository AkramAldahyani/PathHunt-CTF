// A bounded sliding window for auth attempts; flag limits use persistent audit rows.
export function rateLimiter({
  limit = 10,
  windowMs = 60000,
  now = Date.now,
} = {}) {
  const attempts = new Map();
  return (key) => {
    const cutoff = now() - windowMs;
    for (const [entry, times] of attempts)
      if (times.at(-1) <= cutoff) attempts.delete(entry);
    const times = (attempts.get(key) || []).filter((time) => time > cutoff);
    if (times.length >= limit || (!attempts.has(key) && attempts.size >= 10000))
      return false;
    times.push(now());
    attempts.set(key, times);
    return true;
  };
}
