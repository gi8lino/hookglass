package server

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// capturedRequest excludes query parameters and headers that may contain credentials.
type capturedRequest struct {
	// Timestamp records acceptance in UTC.
	Timestamp time.Time `json:"timestamp"`
	// Method identifies the HTTP verb.
	Method string `json:"method"`
	// Path identifies the receiving route.
	Path string `json:"path"`
	// Body contains the webhook payload as text.
	Body string `json:"body"`
}

// requestHistory retains the most recent accepted webhooks in a circular buffer.
type requestHistory struct {
	// mu protects entries and oldest.
	mu sync.Mutex
	// limit bounds retained entries without preallocating storage.
	limit int
	// entries grows until the limit is reached.
	entries []capturedRequest
	// oldest is the first entry in chronological order.
	oldest int
}

// record appends an accepted webhook, replacing the oldest entry at capacity.
func (h *requestHistory) record(r *http.Request, body string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	entry := capturedRequest{Timestamp: time.Now().UTC(), Method: r.Method, Path: r.URL.Path, Body: body}
	if len(h.entries) < h.limit {
		h.entries = append(h.entries, entry)
		return
	}

	h.entries[h.oldest] = entry
	h.oldest = (h.oldest + 1) % h.limit
}

// snapshot copies entries in acceptance order before writing to a potentially slow client.
func (h *requestHistory) snapshot() []capturedRequest {
	h.mu.Lock()
	defer h.mu.Unlock()

	result := make([]capturedRequest, 0, len(h.entries))
	result = append(result, h.entries[h.oldest:]...)
	return append(result, h.entries[:h.oldest]...)
}

// list returns a non-cacheable JSON array, including an empty array after reset.
func (h *requestHistory) list(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.snapshot())
}

// clear drops all references to retained bodies.
func (h *requestHistory) clear(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	h.entries = nil
	h.oldest = 0
	h.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}
