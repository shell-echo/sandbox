// Package redissession implements a distributed, multi-replica HA Fleet
// browser SessionRepository backed by Redis/Valkey with atomic Lua scripts
// over hash-tagged keys and Pub/Sub revocation fan-out (ADR 0065).
//
// Containment invariant: this leaf package is the ONLY Fleet package allowed
// to import github.com/redis/go-redis/v9.
package redissession

import "github.com/redis/go-redis/v9"

// All keys in a script share the hash tag {<prefix>} so multi-key Lua scripts
// execute atomically on standalone Redis, Sentinel, and Redis Cluster.

// createSessionScript:
// KEYS[1] = fleet:{<prefix>}:sessions (HASH)
// KEYS[2] = fleet:{<prefix>}:deadlines (ZSET)
// ARGV[1] = sessionKey (64 lowercase hex chars = sha256(sessionID))
// ARGV[2] = encoded record "<expiresAtMs>|<json>"
// ARGV[3] = optional test nowMs (<= 0 uses authoritative Redis server TIME, M23)
// ARGV[4] = idleTTLMs
// ARGV[5] = maxSessions
// ARGV[6] = safetyTTLMs
// Returns 1 on success, 0 if maxSessions capacity is exhausted.
var createSessionScript = redis.NewScript(`
local sessionsKey = KEYS[1]
local deadlinesKey = KEYS[2]
local skey = ARGV[1]
local payload = ARGV[2]
local nowMs = tonumber(ARGV[3])
if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end
local idleTTLMs = tonumber(ARGV[4])
local maxSessions = tonumber(ARGV[5])
local safetyTTLMs = tonumber(ARGV[6])

local sep = string.find(payload, "|", 1, true)
if not sep then
  return 0
end
local expiresAtMs = tonumber(string.sub(payload, 1, sep - 1))
if not expiresAtMs or nowMs >= expiresAtMs then
  return 0
end
local deadlineMs = nowMs + idleTTLMs
if expiresAtMs < deadlineMs then
  deadlineMs = expiresAtMs
end

local expired = redis.call('ZRANGEBYSCORE', deadlinesKey, '-inf', nowMs)
if #expired > 0 then
  for i = 1, #expired do
    redis.call('HDEL', sessionsKey, expired[i])
  end
  redis.call('ZREMRANGEBYSCORE', deadlinesKey, '-inf', nowMs)
end

local exists = redis.call('HEXISTS', sessionsKey, skey)
if exists == 0 then
  local count = redis.call('ZCARD', deadlinesKey)
  if count >= maxSessions then
    return 0
  end
end

redis.call('HSET', sessionsKey, skey, payload)
redis.call('ZADD', deadlinesKey, deadlineMs, skey)
redis.call('PEXPIRE', sessionsKey, safetyTTLMs)
redis.call('PEXPIRE', deadlinesKey, safetyTTLMs)
return 1
`)

// getAndTouchScript:
// KEYS[1] = fleet:{<prefix>}:sessions
// KEYS[2] = fleet:{<prefix>}:deadlines
// ARGV[1] = sessionKey
// ARGV[2] = optional test nowMs (<= 0 uses authoritative Redis server TIME, M23)
// ARGV[3] = idleTTLMs
// ARGV[4] = safetyTTLMs
// Returns {1, payload} if active (and monotonically extends deadline up to expiresAtMs),
// or {0, ""} if missing or expired (nowMs >= deadlineMs).
var getAndTouchScript = redis.NewScript(`
local sessionsKey = KEYS[1]
local deadlinesKey = KEYS[2]
local skey = ARGV[1]
local nowMs = tonumber(ARGV[2])
if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end
local idleTTLMs = tonumber(ARGV[3])
local safetyTTLMs = tonumber(ARGV[4])

local scoreStr = redis.call('ZSCORE', deadlinesKey, skey)
if not scoreStr then
  redis.call('HDEL', sessionsKey, skey)
  return {0, ""}
end
local deadlineMs = tonumber(scoreStr)
if nowMs >= deadlineMs then
  redis.call('HDEL', sessionsKey, skey)
  redis.call('ZREM', deadlinesKey, skey)
  return {0, ""}
end

local payload = redis.call('HGET', sessionsKey, skey)
if not payload then
  redis.call('ZREM', deadlinesKey, skey)
  return {0, ""}
end

local sep = string.find(payload, "|", 1, true)
if not sep then
  redis.call('HDEL', sessionsKey, skey)
  redis.call('ZREM', deadlinesKey, skey)
  return {0, ""}
end
local expiresAtMs = tonumber(string.sub(payload, 1, sep - 1))
if not expiresAtMs or nowMs >= expiresAtMs then
  redis.call('HDEL', sessionsKey, skey)
  redis.call('ZREM', deadlinesKey, skey)
  return {0, ""}
end

local newDeadlineMs = nowMs + idleTTLMs
if expiresAtMs < newDeadlineMs then
  newDeadlineMs = expiresAtMs
end
-- M23: Only extend deadline monotonically so cross-replica clock skew or
-- out-of-order concurrent touches never shorten an active session's deadline.
if newDeadlineMs > deadlineMs then
  redis.call('ZADD', deadlinesKey, newDeadlineMs, skey)
end
redis.call('PEXPIRE', sessionsKey, safetyTTLMs)
redis.call('PEXPIRE', deadlinesKey, safetyTTLMs)
return {1, payload}
`)

// isActiveScript checks whether an already-hashed sessionKey is live WITHOUT
// extending idle expiry or mutating LastSeenAt (ADR 0065 C4).
// KEYS[1] = fleet:{<prefix>}:sessions
// KEYS[2] = fleet:{<prefix>}:deadlines
// ARGV[1] = sessionKey (already sha256 hex)
// ARGV[2] = nowMs
// Returns 1 if active, 0 otherwise.
var isActiveScript = redis.NewScript(`
local sessionsKey = KEYS[1]
local deadlinesKey = KEYS[2]
local skey = ARGV[1]
local nowMs = tonumber(ARGV[2])
if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local scoreStr = redis.call('ZSCORE', deadlinesKey, skey)
if not scoreStr then
  return 0
end
if nowMs >= tonumber(scoreStr) then
  return 0
end
if redis.call('HEXISTS', sessionsKey, skey) == 0 then
  return 0
end
return 1
`)

// revokeSessionScript atomically deletes the session from both HASH and ZSET
// and publishes sessionKey to the Pub/Sub revocation channel for peer replicas.
// KEYS[1] = fleet:{<prefix>}:sessions
// KEYS[2] = fleet:{<prefix>}:deadlines
// ARGV[1] = sessionKey
// ARGV[2] = revocationChannel
var revokeSessionScript = redis.NewScript(`
local sessionsKey = KEYS[1]
local deadlinesKey = KEYS[2]
local skey = ARGV[1]
local revChannel = ARGV[2]

local removed = redis.call('HDEL', sessionsKey, skey)
redis.call('ZREM', deadlinesKey, skey)
redis.call('PUBLISH', revChannel, skey)
return removed
`)

// countActiveScript prunes expired sessions and returns the active count.
// KEYS[1] = fleet:{<prefix>}:sessions
// KEYS[2] = fleet:{<prefix>}:deadlines
// ARGV[1] = nowMs
var countActiveScript = redis.NewScript(`
local sessionsKey = KEYS[1]
local deadlinesKey = KEYS[2]
local nowMs = tonumber(ARGV[1])
if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local expired = redis.call('ZRANGEBYSCORE', deadlinesKey, '-inf', nowMs)
if #expired > 0 then
  for i = 1, #expired do
    redis.call('HDEL', sessionsKey, expired[i])
  end
  redis.call('ZREMRANGEBYSCORE', deadlinesKey, '-inf', nowMs)
end
return redis.call('ZCARD', deadlinesKey)
`)
