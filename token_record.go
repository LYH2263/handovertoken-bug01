package handovertoken

import (
	"time"

	"github.com/LYH2263/go-handovertoken/internal/clone"
)

type tokenRecord struct {
	token  Token
	secret string
}

func newTokenRecord(t Token, secret string) *tokenRecord {
	// 入库即落本：复制 Payload，使记录持有一份独立副本，
	// 不再挂调用方切片。之后调用方对原缓冲做二次编码/patch
	// 都不会污染已入库版本，Get 读出的授权体始终与入库时一致。
	t.Payload = clone.Bytes(t.Payload)
	return &tokenRecord{token: t, secret: secret}
}

func (r *tokenRecord) view() Token {
	cp := r.token
	cp.Payload = clone.Bytes(r.token.Payload)
	return cp
}

func (r *tokenRecord) expired(now time.Time) bool {
	if r.token.State == StateConsumed || r.token.State == StateRevoked {
		return false
	}
	return !r.token.LeaseExpiresAt.IsZero() && !now.Before(r.token.LeaseExpiresAt)
}

func (r *tokenRecord) markLeased(ttl time.Duration, now time.Time) {
	r.token.State = StateLeased
	r.token.LeaseExpiresAt = now.Add(ttl)
	r.token.TTL = ttl
}

func (r *tokenRecord) renewLease(ttl time.Duration, maxRenew int, now time.Time) error {
	if r.token.State == StateConsumed {
		return ErrConsumed
	}
	if r.token.State == StateRevoked {
		return ErrRevoked
	}
	if r.expired(now) {
		return ErrExpired
	}
	if maxRenew > 0 && r.token.RenewCount >= maxRenew {
		return ErrRenewLimit
	}
	r.token.RenewCount++
	r.token.State = StateLeased
	r.token.LeaseExpiresAt = now.Add(ttl)
	r.token.TTL = ttl
	return nil
}

func (r *tokenRecord) consume(consumer string, now time.Time) error {
	if r.token.State == StateConsumed {
		return ErrConsumed
	}
	if r.token.State == StateRevoked {
		return ErrRevoked
	}
	if r.expired(now) {
		r.token.State = StateExpired
		return ErrExpired
	}
	r.token.State = StateConsumed
	r.token.Consumer = consumer
	r.token.ConsumedAt = now
	return nil
}

func (r *tokenRecord) revoke(reason, actor string, now time.Time) {
	r.token.State = StateRevoked
	r.token.RevokeReason = reason
	r.token.RevokedAt = now
}
