package kawaa

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signLegacyTest(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func signV2Test(payload []byte, secret string, ts int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(payload)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestWebhookV2HeaderAndCandidateCaps(t *testing.T) {
	payload := []byte(`{"event":"job.completed"}`)
	secret := "whsec_test_secret"
	now := time.Now().Unix()
	valid := signV2Test(payload, secret, now)
	parts := strings.SplitN(valid, ",", 2)
	require.Len(t, parts, 2)
	tsPart, validSig := parts[0], parts[1]
	dummy := "v1=" + strings.Repeat("a", 64)

	sixteen := []string{tsPart}
	for i := 0; i < 15; i++ {
		sixteen = append(sixteen, dummy)
	}
	sixteen = append(sixteen, validSig)
	assert.True(t, VerifyWebhookSignatureV2(payload, strings.Join(sixteen, ","), secret))

	seventeen := []string{tsPart}
	for i := 0; i < 16; i++ {
		seventeen = append(seventeen, dummy)
	}
	seventeen = append(seventeen, validSig)
	assert.False(t, VerifyWebhookSignatureV2(payload, strings.Join(seventeen, ","), secret))

	oversized := valid + ",x=" + strings.Repeat("a", 8200)
	assert.False(t, VerifyWebhookSignatureV2(payload, oversized, secret))
}

func TestLegacyWebhookSignatureCaseInsensitiveAndStrictHex(t *testing.T) {
	payload := []byte(`{"event":"job.completed"}`)
	secret := "whsec_test_secret"
	sig := signLegacyTest(payload, secret)

	assert.True(t, VerifyWebhookSignature(payload, "sha256="+strings.ToUpper(sig), secret))
	assert.True(t, VerifyWebhookSignature(payload, strings.ToUpper(sig), secret))
	assert.False(t, VerifyWebhookSignature(payload, "sha256="+sig+"ff", secret))
	assert.False(t, VerifyWebhookSignature(payload, "sha256="+strings.Repeat("z", 64), secret))
}

func TestWebhookHTTPHandlerRejectsOversizedBodyWith413(t *testing.T) {
	handler := NewWebhookHandler("whsec_test_secret")
	called := false
	httpHandler := handler.HTTPHandler(func(e *WebhookEvent) error {
		called = true
		return nil
	})

	oversized := bytes.Repeat([]byte("a"), int(MaxWebhookBodyBytes)+1)
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(oversized))
	rec := httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.False(t, called)
}

func TestNothingChargedPreservedAndSuppressedAcrossRetries(t *testing.T) {
	t.Run("preserved on direct refusal", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"success":false,"error":{"code":"INSUFFICIENT_CREDITS","message":"no credits","nothing_charged":true}}`))
		}))
		defer srv.Close()

		client := NewClient("ev_test", WithBaseURL(srv.URL), WithMaxRetries(0))
		_, err := client.Verify(context.Background(), "a@example.com")
		require.Error(t, err)
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.True(t, apiErr.NothingCharged)
	})

	t.Run("suppressed after earlier 5xx attempt", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if atomic.AddInt32(&calls, 1) == 1 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"success":false,"error":{"code":"BAD_GATEWAY","message":"upstream"}}`))
				return
			}
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"success":false,"error":{"code":"RATE_LIMITED","message":"slow","retry_after_seconds":120,"nothing_charged":true}}`))
		}))
		defer srv.Close()

		client := NewClient("ev_test", WithBaseURL(srv.URL), WithMaxRetries(2))
		client.retryBaseDelay = time.Millisecond
		_, err := client.Verify(context.Background(), "a@example.com")
		require.Error(t, err)
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
		assert.False(t, apiErr.NothingCharged, "earlier 5xx may have charged")
	})
}

func TestGetJobStatusPageSendsNextKeyAndBackoffShiftIsBounded(t *testing.T) {
	var seenQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"j1","status":"completed","has_more":false,"results":[]}}`))
	}))
	defer srv.Close()

	client := NewClient("ev_test", WithBaseURL(srv.URL), WithMaxRetries(0))
	_, err := client.GetJobStatusPage(context.Background(), "j1", true, "cursor-2")
	require.NoError(t, err)
	assert.Contains(t, seenQuery, "include_results=true")
	assert.Contains(t, seenQuery, "next_key=cursor-2")

	assert.Greater(t, client.backoff(100), time.Duration(0))
}
