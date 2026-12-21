// Package server serves webhook echo and optional authenticated endpoints.
package server

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/gi8lino/hookglass/internal/verification"
)

const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 30 * time.Second
)

// Options controls request size, retention and webhook acknowledgements.
type Options struct {
	// MaxBodyBytes limits each incoming webhook.
	MaxBodyBytes int64
	// HistoryLimit enables request history when positive.
	HistoryLimit int
	// ResponseCode defaults to 204 when unset.
	ResponseCode int
}

// New creates an HTTP server with echo, health and enabled verification routes.
func New(address string, options Options, verifiers verification.Routes, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	if options.ResponseCode == 0 {
		options.ResponseCode = http.StatusNoContent
	}

	var history *requestHistory
	if options.HistoryLimit > 0 {
		history = &requestHistory{limit: options.HistoryLimit}
		mux.HandleFunc("GET /requests", history.list)
		mux.HandleFunc("DELETE /requests", history.clear)
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /echo", receive(options, history, nil, logger))
	if verifiers.HMAC != nil {
		mux.HandleFunc("POST /hmac", receive(options, history, verifiers.HMAC, logger))
	}
	if verifiers.Header != nil {
		mux.HandleFunc("POST /header", receive(options, history, verifiers.Header, logger))
	}
	if verifiers.Bearer != nil {
		mux.HandleFunc("POST /bearer", receive(options, history, verifiers.Bearer, logger))
	}

	return &http.Server{
		Addr:              address,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
}

// receive logs accepted requests without exposing authentication headers.
func receive(options Options, history *requestHistory, verifier verification.Verifier, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, options.MaxBodyBytes))
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "invalid request body", http.StatusBadRequest)
			}
			return
		}

		if verifier != nil && !verifier.Valid(r, body, time.Now()) {
			http.Error(w, "verification failed", http.StatusUnauthorized)
			return
		}

		payload := string(body)
		if history != nil {
			history.record(r, payload)
		}

		logger.InfoContext(
			r.Context(),
			"webhook received",
			"event", "webhook_received",
			"method", r.Method,
			"path", r.URL.Path,
			"content_type", r.Header.Get("Content-Type"),
			"verified", verifier != nil,
			"body", payload,
		)

		w.WriteHeader(options.ResponseCode)
	}
}
