package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gi8lino/hookglass/internal/verification"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// exchange sends a request directly through the configured HTTP routes.
func exchange(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer private-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestHistoryDisabled(t *testing.T) {
	t.Parallel()
	handler := New("", Options{MaxBodyBytes: 32}, verification.Routes{}, slog.New(slog.DiscardHandler)).Handler
	assert.Equal(t, 404, exchange(handler, "GET", "/requests", "").Code)
	assert.Equal(t, 404, exchange(handler, "DELETE", "/requests", "").Code)
}

func TestHistory(t *testing.T) {
	t.Parallel()
	options := Options{MaxBodyBytes: 8, HistoryLimit: 2, ResponseCode: 503}
	handler := New("", options, verification.Routes{}, slog.New(slog.DiscardHandler)).Handler

	assert.JSONEq(t, "[]", exchange(handler, "GET", "/requests", "").Body.String())
	assert.Equal(t, 204, exchange(handler, "GET", "/healthz", "").Code)
	assert.Equal(t, 503, exchange(handler, "POST", "/echo", "first").Code)
	assert.Equal(t, 503, exchange(handler, "POST", "/echo?token=private-query", "second").Code)
	assert.Equal(t, 503, exchange(handler, "POST", "/echo", "third").Code)
	assert.Equal(t, 413, exchange(handler, "POST", "/echo", "oversized").Code)

	response := exchange(handler, "GET", "/requests", "")
	require.Equal(t, 200, response.Code)
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.NotContains(t, response.Body.String(), "private-token")
	assert.NotContains(t, response.Body.String(), "private-query")

	var entries []capturedRequest
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &entries))
	require.Len(t, entries, 2)
	assert.Equal(t, "second", entries[0].Body)
	assert.Equal(t, "third", entries[1].Body)
	assert.Equal(t, "/echo", entries[0].Path)
	assert.Equal(t, "POST", entries[0].Method)
	assert.False(t, entries[0].Timestamp.IsZero())

	assert.Equal(t, 204, exchange(handler, "DELETE", "/requests", "").Code)
	assert.JSONEq(t, "[]", exchange(handler, "GET", "/requests", "").Body.String())
	assert.Equal(t, 503, exchange(handler, "POST", "/echo", "next").Code)
	assert.Contains(t, exchange(handler, "GET", "/requests", "").Body.String(), "next")
}

func TestConcurrentHistory(t *testing.T) {
	t.Parallel()
	h := &requestHistory{limit: 4}
	request := httptest.NewRequest("POST", "/echo", nil)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() { h.record(request, "test") })
		wg.Go(func() { assert.LessOrEqual(t, len(h.snapshot()), 4) })
		wg.Go(func() { h.clear(httptest.NewRecorder(), nil) })
	}
	wg.Wait()
	assert.LessOrEqual(t, len(h.snapshot()), 4)
}
