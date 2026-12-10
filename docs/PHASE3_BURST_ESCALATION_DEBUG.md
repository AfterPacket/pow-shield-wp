# Phase 3: Burst Escalation Inconsistency - Root Cause Analysis

**Status:** Investigating inconsistent escalation (1-3 of 40 instead of consistent after 30)  
**Date:** 2026-12-10

---

## Code Flow: Burst Detection

```
Every request to / (or any gate endpoint):
  ├─ Challenge.php::render()
  ├─   PowRisk::score($r, $cid)
  ├─     $burst = PowState::bump('burst', $r->ip, 60)  ← INCREMENT counter
  ├─     if ($burst > 30) score += 20
  ├─   tierFromScore(score)  
  ├─     if score >= 20: return tier 1  
  ├─   bitsForTier(tier)
  ├─     tier 1 → 20 bits
  └─ Return challenge with 20 bits
```

**Expected behavior:**
- Requests 1-30: burst = 1,2,...,30 (all ≤ 30) → 18 bits
- Requests 31-40: burst = 31,32,...,40 (all > 30) → 20 bits

**Observed behavior:**
- Request 1: 18 bits
- Requests 2-29: 18 bits (mostly)
- Request 30: 18 bits (sometimes)
- Request 31-40: 20 bits (1-3 of these, not all)

---

## Three Likely Root Causes

### Cause 1: Requests Are Too Slow (Most Likely)

**TTL_BURST = 60 seconds** means burst counter expires if >60s has passed since it was set.

**Example timeline:**
```
Request  Time    Burst Counter  Expire?
1        0:00    1              -
10       0:05    10             -
20       0:10    20             -
30       0:15    30             -
31       0:20    31             ✓ Request 1 expires (20s old)
32       0:25    31             ✓ Request 2 expires
...
40       1:05    30             ✓ Request 10+ expired, counter resets
```

If requests arrive slower than 1 per 2 seconds, early requests expire before reaching 40.

**Test to confirm:**
```bash
# SLOW test (submits over 40 seconds)
for i in {1..40}; do
  curl -s "https://your-domain.com/?id=$i" | grep BITS
  sleep 1  # 1 second between requests
done
# Expected: First 30 get 18, last 10 get 20
# Actual if slow: Most get 18, counter keeps resetting
```

### Cause 2: Requests From Different IPs

Burst counter is keyed by IP address. If requests come from different IPs:
- Each IP gets its own burst counter
- Each only sees 1-5 requests
- No IP reaches burst > 30

**Test to confirm:**
```bash
# Check if all requests from same IP
curl -s -H 'X-Forwarded-For: 1.2.3.4' "https://your-domain.com/" | grep -o 'Remote-Addr: [^<]*'
curl -s -H 'X-Forwarded-For: 5.6.7.8' "https://your-domain.com/" | grep -o 'Remote-Addr: [^<]*'
# Should both show same IP if behind Cloudflare/proxy
```

### Cause 3: Requests Go Through Different Code Paths

Some requests might not call `Challenge::render()`, so they don't trigger burst detection.

**Example:**
- POST to /wp-json/ might hit action endpoint, not challenge
- Already-verified cookies bypass challenge
- Some paths might be excluded

**Test to confirm:**
```bash
# Verify all requests hit challenge endpoint
for i in {1..50}; do
  curl -s -v "https://your-domain.com/?id=$i" 2>&1 | grep -E '< HTTP|challenge|pow'
done | sort | uniq -c
# All should show challenge/pow logic
```

---

## Detailed Investigation Steps

### Step 1: Confirm Your IP

```bash
curl -s https://your-domain.com/ | grep -i 'your.*ip\|remote.*addr\|x-forwarded'
# Should always show same IP if connected directly
# Should show Cloudflare edge IP if behind Cloudflare
```

### Step 2: Rapid-Fire 50 Requests (In Parallel)

This ensures all requests arrive within 60-second window:

```bash
# Submit 50 rapid requests in parallel (all start at same time)
time for i in {1..50}; do
  curl -s "https://your-domain.com/?id=$(date +%s)_$i" &
done | wait

# Count results
# Expected: First 30 have 18 bits, rest have 20 bits
```

### Step 3: Sequential Rapid Requests

```bash
# Submit 50 requests back-to-back (1-2 per second)
for i in {1..50}; do
  bits=$(curl -s "https://your-domain.com/?id=$(date +%s)_$i" | grep -o "data-pow-bits=\"[0-9]*\"" | cut -d'"' -f2)
  echo "Request $i: $bits bits"
done
```

### Step 4: Check State Store

If you have VPS access:

```bash
# SSH to VPS
ssh user@lassiter.eu

# Check current burst counter value
php -r "
  // Assuming APCu store
  \$keys = apcu_cache_info();
  foreach (\$keys['cache_list'] as \$item) {
    if (strpos(\$item['key'], 'burst:') !== false) {
      echo \$item['key'] . ': ' . apcu_fetch(\$item['key']) . PHP_EOL;
    }
  }
"

# Or check the decision log
tail -100 /home/lassiter/ab_pow_state/log/*current* | grep -i 'burst\|score'
```

### Step 5: Enable Debug Mode

```bash
# If AB_POW_DEBUG=1 is configured, add ?debug=1 to see the score breakdown
curl -s 'https://your-domain.com/?debug=1' 2>&1 | grep -A5 'score\|why\|burst'

# Look for:
# - "burst: 31" (counter value)
# - "score: 20" (risk score)
# - "bits: 20" (difficulty)
```

---

## Most Likely Fix: Request Timing

If you're running requests sequentially with delays, the burst counter expires.

**Solution:**
- Use parallel requests: `for ... & done`
- Or increase `TTL_BURST` from 60 to 300 seconds
- Or change threshold from >30 to >10 (escalates faster)

**Code change to increase TTL (if needed):**
```php
// In __ab/lib/Risk.php, line 15:
public const TTL_BURST = 300;  // Was 60, now 5 minutes
```

---

## Hypothesis: Most Likely Explanation

Based on Claude's report:
- Run 1: 1 of 40 escalated
- Run 2: 3 of 40 escalated

This pattern suggests:
1. ✅ Burst detection is working (some requests escalate)
2. ⚠️ But only after a long delay or when requests are very fast
3. 🎯 Likely cause: Request timing - requests arriving too slowly to all accumulate in 60s window

**Expected to see if testing manually:**
- If you submit 50 requests very rapidly (all in <5 seconds): ALL after 30 should be 20 bits
- If you submit requests spaced out (1 per second): Counter keeps expiring, most will be 18 bits

---

## Action Plan

### Test 1: Rapid Parallel Requests (5 seconds)
```bash
time for i in {1..50}; do
  curl -s "https://your-domain.com/?req=$i" &
done | wait
# Count 18 vs 20 bits in output
```

Should see: 30× 18 bits, 20× 20 bits

### Test 2: Sequential Requests (slow, 1 per second)
```bash
for i in {1..50}; do
  bits=$(curl -s "https://your-domain.com/?req=$i" | grep -o 'bits="[0-9]*"' | head -1)
  echo "Request $i: $bits"
  sleep 1
done
```

Might see: Mostly 18 bits (counter keeps expiring)

### Test 3: If Need to Fix

If Test 1 fails (doesn't escalate at 30+), it's a real bug in burst detection.
If Test 1 passes but Test 2 fails, it's just timing - normal behavior.

---

## Summary

| Test Scenario | Expected | Why |
|---------------|----------|-----|
| 50 rapid requests in <5s | 30×18, 20×20 | Burst counter accumulates in 60s window |
| 50 sequential 1/sec | Mostly 18 | Counter expires while waiting for more requests |
| 50 requests over 90s | Mostly 18 | TTL (60s) expires, counter resets |

**Most likely:** Requests are coming in slowly, so by request 50, early ones have expired.

**Fix:** Use parallel requests, or document that burst is calculated per 60-second window (not total request count).

---

**Next Phase:** Based on test results, we can either:
1. Document current behavior as correct
2. Increase TTL_BURST to 300 seconds
3. Lower threshold from >30 to >15
4. Implement sliding-window decay instead of fixed TTL

---

## Code Reference

- `__ab/lib/Risk.php` lines 13-70: Risk scoring logic
- `__ab/lib/Challenge.php` lines 140-142: Challenge issuance with burst detection
- `__ab/lib/State.php` lines 29-36: Atomic counter implementation
- Key setting: `AB_BITS_T1` (default 20) for tier 1 difficulty

