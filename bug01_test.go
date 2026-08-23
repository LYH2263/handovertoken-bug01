package handovertoken_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	handovertoken "github.com/LYH2263/go-handovertoken"
)

func TestBug01_IssuePayloadIsolate(t *testing.T) {
	svc := newTestService(t)
	payload := []byte("alpha")
	res, err := svc.Issue(context.Background(), handovertoken.IssueRequest{
		Subject: "job/42",
		Issuer:  "ops",
		Holder:  "svc-a",
		Payload: payload,
		TTL:     time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload[0] = 'A'
	tok, err := svc.Get(res.Token.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(tok.Payload, payload) {
		t.Fatalf("payload aliased: %q", tok.Payload)
	}
}
