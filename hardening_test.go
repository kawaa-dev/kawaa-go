package kawaa

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithBaseURLStripsTrailingSlashes(t *testing.T) {
	var seenPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"account":{"user_id":"u1","email":"u@example.com","plan":"free","created_at":"2026-01-01T00:00:00Z"},"credits":{"balance":100,"used_this_month":0,"monthly_allowance":100}}}`))
	}))
	defer server.Close()

	client := NewClient("ev_test_key", WithBaseURL(server.URL+"///"))
	assert.Equal(t, server.URL, client.baseURL)

	account, err := client.GetAccount(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "/v1/account", seenPath)
	assert.Equal(t, 100.0, account.CreditsRemaining)
}

func TestDownloadResultsCSVRetriesOn429And503(t *testing.T) {
	t.Run("retries 429 and returns CSV", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/v1/jobs/job-csv-429/download", r.URL.Path)
			assert.Equal(t, "csv", r.URL.Query().Get("format"))
			if attempts.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"success":false,"error":{"code":"RATE_LIMITED","message":"slow down","retry_after_seconds":0}}`))
				return
			}
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte("email,status,score\na@example.com,valid,95\n"))
		}))
		defer server.Close()

		client := NewClient("ev_test_key", WithBaseURL(server.URL+"/"), WithMaxRetries(2))
		client.retryBaseDelay = time.Millisecond

		csv, err := client.DownloadResultsCSV(context.Background(), "job-csv-429")
		require.NoError(t, err)
		assert.Equal(t, int32(2), attempts.Load())
		assert.Contains(t, csv, "a@example.com,valid,95")
	})

	t.Run("retries 503 and returns CSV", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) < 3 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"success":false,"error":{"code":"SERVICE_UNAVAILABLE","message":"temporary"}}`))
				return
			}
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte("email,status,score\nb@example.com,valid,90\n"))
		}))
		defer server.Close()

		client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(2))
		client.retryBaseDelay = time.Millisecond

		csv, err := client.DownloadResultsCSV(context.Background(), "job-csv-503")
		require.NoError(t, err)
		assert.Equal(t, int32(3), attempts.Load())
		assert.Contains(t, csv, "b@example.com,valid,90")
	})

	t.Run("translates 409 CONFLICT without retrying", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"success":false,"error":{"code":"CONFLICT","message":"short export","retryable":true}}`))
		}))
		defer server.Close()

		client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(2))
		client.retryBaseDelay = time.Millisecond

		_, err := client.DownloadResultsCSV(context.Background(), "job-csv-409")
		require.Error(t, err)
		assert.Equal(t, int32(1), attempts.Load())
		var incompleteErr *IncompleteExportError
		require.True(t, errors.As(err, &incompleteErr))
		assert.Equal(t, "job-csv-409", incompleteErr.JobID)
	})

	t.Run("refuses redirects without retrying", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Location", "https://evil.example/steal")
			w.WriteHeader(http.StatusFound)
		}))
		defer server.Close()

		client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(2))
		client.retryBaseDelay = time.Millisecond

		_, err := client.DownloadResultsCSV(context.Background(), "job-csv-302")
		require.Error(t, err)
		assert.Equal(t, int32(1), attempts.Load())
		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.Equal(t, http.StatusFound, apiErr.StatusCode)
	})
}

func TestWaitForJobPollsWithoutResultsThenFetchesResultsOnce(t *testing.T) {
	var includeResultsParams []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		includeResultsParams = append(includeResultsParams, r.URL.Query().Get("include_results"))
		w.Header().Set("Content-Type", "application/json")
		switch len(includeResultsParams) {
		case 1:
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-poll","status":"processing","total_emails":2,"processed_emails":1,"progress_percent":50}}`))
		case 2:
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-poll","status":"completed","total_emails":2,"processed_emails":2,"progress_percent":100}}`))
		default:
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-poll","status":"completed","total_emails":2,"processed_emails":2,"progress_percent":100,"results":[{"email":"a@example.com","status":"valid","quality_score":95}]}}`))
		}
	}))
	defer server.Close()

	client := NewClient("ev_test_key", WithBaseURL(server.URL))
	result, err := client.WaitForJob(context.Background(), "job-poll", time.Millisecond, time.Second)
	require.NoError(t, err)
	assert.Equal(t, []string{"false", "false", "true"}, includeResultsParams)
	require.Len(t, result.Results, 1)
	assert.Equal(t, "a@example.com", result.Results[0].Email)
}

func TestWaitForJobPropagatesTerminalResultsFetchError(t *testing.T) {
	var includeResultsParams []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		includeResultsParams = append(includeResultsParams, r.URL.Query().Get("include_results"))
		w.Header().Set("Content-Type", "application/json")
		if len(includeResultsParams) == 1 {
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-superseded","status":"completed","total_emails":2,"processed_emails":2,"progress_percent":100}}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"success":false,"error":{"code":"RESULT_SUPERSEDED","message":"Results were superseded","retryable":false}}`))
	}))
	defer server.Close()

	client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(0))
	result, err := client.WaitForJob(context.Background(), "job-superseded", time.Millisecond, time.Second)
	require.Nil(t, result)
	require.Error(t, err)
	var apiErr *APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	assert.Equal(t, "RESULT_SUPERSEDED", apiErr.Code)
	assert.Equal(t, []string{"false", "true"}, includeResultsParams)
}

func TestDownloadResultsCSVValidatesContentTypeCaseInsensitively(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/jobs/job-html/download":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>proxy error</html>"))
		case "/v1/jobs/job-upper-json/download":
			w.Header().Set("Content-Type", "APPLICATION/JSON; charset=utf-8")
			_, _ = w.Write([]byte(`{"success":false,"error":{"code":"INTERNAL_ERROR","message":"upstream failed"}}`))
		case "/v1/jobs/job-upper-csv/download":
			w.Header().Set("Content-Type", "TEXT/CSV; charset=utf-8")
			_, _ = w.Write([]byte("email,status\na@example.com,valid\n"))
		}
	}))
	defer server.Close()

	client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(0))

	_, err := client.DownloadResultsCSV(context.Background(), "job-html")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "text/html")

	_, err = client.DownloadResultsCSV(context.Background(), "job-upper-json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "upstream failed")

	csv, err := client.DownloadResultsCSV(context.Background(), "job-upper-csv")
	require.NoError(t, err)
	assert.Equal(t, "email,status\na@example.com,valid\n", csv)
}

func TestEnvelopeNullDataReturnsErrorWithIdempotencyKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":null}`))
	}))
	defer server.Close()

	client := NewClient("ev_test_key", WithBaseURL(server.URL), WithMaxRetries(0))
	_, err := client.Verify(context.Background(), "a@example.com", VerifyOptions{
		IdempotencyKey: "idem-null-data-1",
	})
	require.Error(t, err)
	var reqErr *RequestError
	require.True(t, errors.As(err, &reqErr))
	assert.Equal(t, "idem-null-data-1", reqErr.IdempotencyKey)
	assert.Contains(t, err.Error(), "not a JSON object")
}
