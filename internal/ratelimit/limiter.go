package ratelimit

import (
	"math"
	"sync"
	"time"
)

const (
	defaultCleanupInterval = 2 * time.Minute
	defaultBucketIdleTTL   = 10 * time.Minute
	defaultMaxKeys         = 50000
)

type tokenBucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

// Limiter implements a thread-safe per-key token bucket rate limiter with lazy stale-entry cleanup.
type Limiter struct {
	mu           sync.Mutex
	refillPerSec float64
	burst        float64
	buckets      map[string]*tokenBucket
	lastCleanup  time.Time
	now          func() time.Time
}

// NewLimiter creates a token bucket limiter allowing ratePerMinute requests/min with the given burst capacity.
func NewLimiter(ratePerMinute float64, burst int) *Limiter {
	if ratePerMinute <= 0 {
		ratePerMinute = 10
	}
	if burst < 1 {
		burst = 1
	}
	now := time.Now
	return &Limiter{
		refillPerSec: ratePerMinute / 60.0,
		burst:        float64(burst),
		buckets:      make(map[string]*tokenBucket),
		lastCleanup:  now(),
		now:          now,
	}
}

// Allow reports whether a request for key is permitted right now.
func (l *Limiter) Allow(key string) bool {
	ok, _ := l.AllowWait(key)
	return ok
}

// AllowWait checks whether a request for key is allowed; if not, it returns the approximate retry wait duration.
func (l *Limiter) AllowWait(key string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if key == "" {
		key = "unknown"
	} else {
		key = RateLimitKey(key)
	}

	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeCleanupLocked(now)

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= defaultMaxKeys {
			l.forceCleanupLocked(now)
			if len(l.buckets) >= defaultMaxKeys {
				l.evictOldestLocked()
			}
		}
		l.buckets[key] = &tokenBucket{
			tokens:   l.burst - 1,
			lastRef:  now,
			lastSeen: now,
		}
		return true, 0
	}

	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.refillPerSec
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRef = now
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	deficit := 1.0 - b.tokens
	waitSec := deficit / l.refillPerSec
	wait := time.Duration(math.Ceil(waitSec*1000)) * time.Millisecond
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

func (l *Limiter) maybeCleanupLocked(now time.Time) {
	if now.Sub(l.lastCleanup) < defaultCleanupInterval {
		return
	}
	l.forceCleanupLocked(now)
}

func (l *Limiter) forceCleanupLocked(now time.Time) {
	l.lastCleanup = now
	cutoff := now.Add(-defaultBucketIdleTTL)
	for k, b := range l.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}

func (l *Limiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}

type failureEntry struct {
	failures []time.Time
	lastSeen time.Time
}

// FailureLimiter blocks keys that accumulate maxFailures authentication failures within window.
type FailureLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	entries     map[string]*failureEntry
	lastCleanup time.Time
	now         func() time.Time
}

// NewFailureLimiter creates a sliding-window authentication failure limiter.
func NewFailureLimiter(maxFailures int, window time.Duration) *FailureLimiter {
	if maxFailures < 1 {
		maxFailures = 30
	}
	if window <= 0 {
		window = time.Minute
	}
	now := time.Now
	return &FailureLimiter{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string]*failureEntry),
		lastCleanup: now(),
		now:         now,
	}
}

// IsBlocked reports whether key has reached maxFailures within the rolling window.
func (f *FailureLimiter) IsBlocked(key string) (bool, time.Duration) {
	if f == nil {
		return false, 0
	}
	if key == "" {
		key = "unknown"
	} else {
		key = RateLimitKey(key)
	}

	now := f.now()
	cutoff := now.Add(-f.window)

	f.mu.Lock()
	defer f.mu.Unlock()

	f.maybeCleanupLocked(now, cutoff)

	e, ok := f.entries[key]
	if !ok {
		return false, 0
	}
	pruneEntry(e, cutoff)
	if len(e.failures) == 0 {
		delete(f.entries, key)
		return false, 0
	}
	if len(e.failures) < f.maxFailures {
		return false, 0
	}
	retry := e.failures[0].Add(f.window).Sub(now)
	if retry < time.Second {
		retry = time.Second
	}
	return true, retry
}

// RecordFailure records an authentication failure timestamp for key.
func (f *FailureLimiter) RecordFailure(key string) {
	if f == nil {
		return
	}
	if key == "" {
		key = "unknown"
	} else {
		key = RateLimitKey(key)
	}

	now := f.now()
	cutoff := now.Add(-f.window)

	f.mu.Lock()
	defer f.mu.Unlock()

	f.maybeCleanupLocked(now, cutoff)

	e, ok := f.entries[key]
	if !ok {
		if len(f.entries) >= defaultMaxKeys {
			f.forceCleanupLocked(now, cutoff)
			if len(f.entries) >= defaultMaxKeys {
				f.evictOldestLocked(cutoff)
			}
		}
		e = &failureEntry{}
		f.entries[key] = e
	} else {
		pruneEntry(e, cutoff)
	}
	if len(e.failures) < f.maxFailures {
		e.failures = append(e.failures, now)
	} else {
		copy(e.failures, e.failures[1:])
		e.failures[len(e.failures)-1] = now
	}
	e.lastSeen = now
}

// Reset clears recorded failures for key (for example after a successful password login).
func (f *FailureLimiter) Reset(key string) {
	if f == nil || key == "" {
		return
	}
	key = RateLimitKey(key)
	f.mu.Lock()
	delete(f.entries, key)
	f.mu.Unlock()
}

func pruneEntry(e *failureEntry, cutoff time.Time) {
	idx := 0
	for idx < len(e.failures) && !e.failures[idx].After(cutoff) {
		idx++
	}
	if idx > 0 {
		n := copy(e.failures, e.failures[idx:])
		e.failures = e.failures[:n]
	}
}

func (f *FailureLimiter) maybeCleanupLocked(now, cutoff time.Time) {
	if now.Sub(f.lastCleanup) < defaultCleanupInterval && now.Sub(f.lastCleanup) < f.window {
		return
	}
	f.forceCleanupLocked(now, cutoff)
}

func (f *FailureLimiter) forceCleanupLocked(now, cutoff time.Time) {
	f.lastCleanup = now
	for k, e := range f.entries {
		if !e.lastSeen.After(cutoff) {
			delete(f.entries, k)
		}
	}
}

func (f *FailureLimiter) evictOldestLocked(cutoff time.Time) {
	// Prefer evicting non-blocked entries so rotating keys cannot clear active blocks.
	var oldestUnblockedKey string
	var oldestUnblockedTime time.Time
	hasUnblocked := false

	var oldestBlockedKey string
	var oldestBlockedTime time.Time
	hasBlocked := false

	for k, e := range f.entries {
		pruneEntry(e, cutoff)
		if len(e.failures) >= f.maxFailures {
			if !hasBlocked || e.lastSeen.Before(oldestBlockedTime) {
				oldestBlockedKey = k
				oldestBlockedTime = e.lastSeen
				hasBlocked = true
			}
			continue
		}
		if !hasUnblocked || e.lastSeen.Before(oldestUnblockedTime) {
			oldestUnblockedKey = k
			oldestUnblockedTime = e.lastSeen
			hasUnblocked = true
		}
	}
	if hasUnblocked {
		delete(f.entries, oldestUnblockedKey)
	} else if hasBlocked {
		delete(f.entries, oldestBlockedKey)
	}
}
