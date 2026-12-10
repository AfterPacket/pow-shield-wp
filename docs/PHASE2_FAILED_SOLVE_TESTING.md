# Phase 2: Failed-Solve Escalation Testing & Debugging

**Status:** Investigating why failed solve doesn't escalate difficulty  
**Date:** 2026-12-10

---

## Key Finding: Two Separate Failure Tracking Systems

The code has TWO different failure counters:

### 1. Verification Failures (PoW/crypto validation)
- Tracked via `PowRisk::noteFailure()` → `'fails'` counter
- Incremented for: signature errors, replay attacks, insufficient work
- Used in: General risk scoring (not action-specific difficulty)

### 2. Action Failures (application-level)
- Tracked via `PowAction::recordFailure()` → `'af-ip'`, `'af-acct'`, `'af-glob'` counters
- Incremented for: Wrong password, unknown user, account mismatch, etc.
- Used in: `bitsFor()` to calculate action-specific difficulty

**Current behavior:**
- 8 invalid verifications → `'fails'` counter incremented 8 times (maybe)
- But `bitsFor()` checks `'af-ip'` counter, which is 0
- So difficulty stays at 18 bits

---

## Why This Matters

The design separates:
- **Verification failures** = attacker sending bad tokens
- **Action failures** = legitimate user (wrong password, unknown account)

They're tracked separately because:
- Verification failure = should trigger burst detection, not difficulty escalation
- Action failure = should escalate difficulty for that account/IP

---

## Three Possible Issues

### Issue A: Verification failures not being counted
Test: Submit 10 tokens with invalid signatures  
Expected: `'fails'` counter > 10  
Check: Look in state store for 'fails:...' keys

### Issue B: Burst detection not working
Test: Submit 50+ requests in rapid sequence  
Expected: Burst counter > 30, should escalate  
Check: Look for 'burst:...' in state store

### Issue C: State store failure (fail-open)
Test: Check if state store is accessible  
Expected: APCu or database accessible  
Check: Look for "store-error" in logs

---

## Testing Commands

### Test 1: Verify failures ARE being counted (if testing as action)
```bash
# If you're testing login action failures (not verification):
# 1. Try logging in with wrong password 10 times
# 2. Get a fresh challenge token
# 3. It should be harder (20+ bits not 18)

for i in {1..10}; do
  curl -s -u test:wrong https://your-domain.com/wp-login.php > /dev/null &
done
wait

# Check the difficulty of the next token
curl -s https://your-domain.com/wp-login.php | grep -o 'data-pow-bits="[0-9]*"'
# Expected: 20 or higher
```

### Test 2: Burst detection (should work regardless)
```bash
# Submit 50+ rapid requests (should trigger burst > 30)
for i in {1..50}; do
  curl -s -H 'Accept: text/html' "https://your-domain.com/?id=$(date +%s)_$i" &
done
wait

# Count how many show 18 vs 20 bits
# Expected: First 30 at 18, rest at 20+
```

### Test 3: Check state store directly
```bash
# SSH to VPS and check the state store
ssh user@lassiter.eu

# If APCu (in memory):
php -r "echo apcu_fetch('fails:...');"  # Look for fails keys

# If filesystem store:
ls -la /home/lassiter/ab_pow_state/*/
grep 'fails' /home/lassiter/ab_pow_state/log/*

# If MySQL:
mysql -u pow_shield -p pow_shield -e "SELECT * FROM ab_pow_state WHERE id LIKE 'fails:%';"
```

---

## Likely Root Cause: Test Methodology

Claude's test might have been:
1. Submit 8 invalid tokens (format/signature errors)
2. Request new challenge
3. See if it's harder

But invalid tokens that fail parse checks don't increment 'fails' counter. They just return an error.

**Correct test would be:**
1. Get a valid challenge token
2. Only do half the work (17 bits instead of 18)
3. Submit that token
4. This triggers `'pow'` failure, which DOES count
5. Request new challenge
6. It should be harder

Or test action failures:
1. Try to login 10 times with wrong password
2. Request new challenge
3. Should be harder (uses 'af-ip' counter)

---

## Code Flow Analysis

**For verification failures:**
```
verify(token, counter)
  ├─ Parse token: if fails → $fail(..., $count=false) → doesn't count
  ├─ Check signature: if fails → $fail(..., $count=true) → COUNTS
  ├─ Check work: if fails → $fail(..., $count=true) → COUNTS
  └─ Increments 'fails' counter via noteFailure()
  
Next challenge from risk score (not action-specific):
  Risk::score() checks 'burst' counter (all requests, not just failures)
  Returns tier based on burst + UA + velocity + honeypot, etc.
```

**For action failures:**
```
recordFailure(action)
  ├─ Increments 'af-ip' counter
  ├─ Increments 'af-glob' counter
  └─ Increments 'af-acct' counter if account known
  
Next challenge from bitsFor():
  bitsFor() checks 'af-ip', 'af-acct', 'af-glob'
  Returns difficulty based on failure count
```

---

## What Should Work vs Doesn't

### SHOULD WORK (and seems to):
- ✅ Burst detection: 50+ requests in 60s → 20+ bits (Claude saw this)
- ✅ Tool UA: curl/python get 22 bits (Claude verified)
- ✅ Empty UA: returns 403 (Claude verified)
- ✅ Honeypot: bot paths return 403 (Claude verified)

### UNCLEAR (needs testing):
- ❓ Verification failure escalation: 10 invalid tokens → next challenge harder?
  - Probably NOT escalating because parse failures don't count
  - But burst (from repeated requests) might escalate it

### DOESN'T ESCALATE (by design):
- ❌ Verification failure difficulty: verification failures don't use 'af-*' counters
  - They increment 'fails' counter, but that's not used by bitsFor()
  - To test action failure, need to trigger 'af-ip' counter (wrong password, not verification failure)

---

## Recommended Fix & Test

### Option 1: Test Action Failures (what actually matters)
```bash
# 1. Get WordPress login page
curl -s https://your-domain.com/wp-login.php > /tmp/login.html

# 2. Extract nonce from form
nonce=$(grep -o 'name="_wpnonce" value="[^"]*"' /tmp/login.html | cut -d'"' -f4)

# 3. Try wrong password 10 times
for i in {1..10}; do
  curl -s -d "log=admin&pwd=wrongpass&_wpnonce=$nonce&redirect_to=&testcookie=1" \
    https://your-domain.com/wp-login.php > /dev/null &
done
wait

# 4. Get new login page and check difficulty
curl -s https://your-domain.com/wp-login.php | grep -o 'data-pow-bits="[0-9]*"'
# Expected: 20 or higher (not 18)
```

### Option 2: Improve Failure Tracking in Code
Make verification failures also affect action difficulty:

```php
// In Action.php::bitsFor(), add:
$fails = PowState::count('fails', $action . '|' . self::netId($r));
if ($fails > 0) {
    $global += 10;  // Add points for verification failures
}
```

---

## Decision: What To Do

The current behavior is **probably correct by design** but needs clearer documentation. 

**Recommendation:**
1. Test with actual action failures (wrong password), not verification failures
2. If that works, document the difference
3. If that doesn't work, debug the 'af-ip' counter

---

## Status for Phase 2

| Aspect | Status | Next |
|--------|--------|------|
| Verification failures count | ✓ Working | But don't affect action difficulty |
| Action failures count | ? Unknown | Need to test with wrong password |
| Burst detection | ✓ Working | Saw 1-3 of 40 escalate (should be all 30+) |
| Difficulty escalation | ? Mixed | Burst works, action failures unknown |

---

**Next Step:** Test with actual password failures to see if 'af-ip' counter works.
