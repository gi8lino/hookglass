package hmacverify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestComponents(t *testing.T) {
	t.Parallel()

	const target = "https://example.test:8443/a%2fb?z=%2f&x=1&x=2"
	const body = "{method}\x00{path}"
	now := time.Unix(1700000000, 0)

	t.Run("all components", func(t *testing.T) {
		t.Parallel()

		verifier, err := New([]byte("secret"), Options{
			Algorithm:         "sha256",
			SignatureHeader:   "X-Signature",
			SignatureEncoding: "hex",
			MessageFormat:     "v1:{host}\n{method}\n{path}\n{query}\n{request-target}\n{timestamp}\n{body}",
			TimestampHeader:   "X-Timestamp",
			TimestampFormat:   "unix",
			MaxAge:            time.Minute,
		})
		require.NoError(t, err)

		request := httptest.NewRequest(http.MethodPost, target, nil)
		request.Header.Set("X-Timestamp", "1700000000")
		request.Header.Set("X-Forwarded-Host", "ignored.example")
		request.Header.Set("X-Signature", signRequestMessage("v1:example.test:8443\nPOST\n/a%2fb\nz=%2f&x=1&x=2\n/a%2fb?z=%2f&x=1&x=2\n1700000000\n"+body))
		require.True(t, verifier.Valid(request, []byte(body), now))

		t.Run("changed method", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.Method = http.MethodPut
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		t.Run("changed path", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.URL.Path = "/other"
			changed.URL.RawPath = ""
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		t.Run("changed escaping", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.URL.RawPath = "/a%2Fb"
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		t.Run("changed query order", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.URL.RawQuery = "x=1&x=2&z=%2f"
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		t.Run("changed host", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.Host = "example.test"
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		t.Run("changed timestamp within freshness window", func(t *testing.T) {
			t.Parallel()
			changed := request.Clone(request.Context())
			changed.Header.Set("X-Timestamp", "1700000001")
			assert.False(t, verifier.Valid(changed, []byte(body), now))
		})

		assert.False(t, verifier.Valid(request, []byte(body+"!"), now))
	})

	t.Run("path excludes query", func(t *testing.T) {
		t.Parallel()

		verifier, err := New([]byte("secret"), Options{
			Algorithm:         "sha256",
			SignatureHeader:   "X-Signature",
			SignatureEncoding: "hex",
			MessageFormat:     "{path}:{body}",
		})
		require.NoError(t, err)

		request := httptest.NewRequest(http.MethodPost, target, nil)
		request.Header.Set("X-Signature", signRequestMessage("/a%2fb:"+body))
		assert.True(t, verifier.Valid(request, []byte(body), now))
		request.URL.RawQuery = "different=1"
		request.Method = http.MethodPut
		request.Host = "different.test"
		assert.True(t, verifier.Valid(request, []byte(body), now))
	})

	t.Run("method only alongside body", func(t *testing.T) {
		t.Parallel()

		verifier, err := New([]byte("secret"), Options{
			Algorithm:         "sha256",
			SignatureHeader:   "X-Signature",
			SignatureEncoding: "hex",
			MessageFormat:     "{body}\n{method}",
		})
		require.NoError(t, err)

		request := httptest.NewRequest(http.MethodPost, target, nil)
		request.Header.Set("X-Signature", signRequestMessage(body+"\nPOST"))
		assert.True(t, verifier.Valid(request, []byte(body), now))
		request.URL.Path = "/other"
		request.URL.RawQuery = "other=1"
		assert.True(t, verifier.Valid(request, []byte(body), now))
		request.Method = http.MethodPut
		assert.False(t, verifier.Valid(request, []byte(body), now))
	})

	t.Run("request target preserves empty query marker", func(t *testing.T) {
		t.Parallel()

		verifier, err := New([]byte("secret"), Options{
			Algorithm:         "sha256",
			SignatureHeader:   "X-Signature",
			SignatureEncoding: "hex",
			MessageFormat:     "{request-target}\n{body}",
		})
		require.NoError(t, err)

		request := httptest.NewRequest(http.MethodPost, "/hmac?", nil)
		request.Header.Set("X-Signature", signRequestMessage("/hmac?\n"+body))
		assert.True(t, verifier.Valid(request, []byte(body), now))
		request.URL.ForceQuery = false
		assert.False(t, verifier.Valid(request, []byte(body), now))
		request.Header.Set("X-Signature", signRequestMessage("/hmac\n"+body))
		assert.True(t, verifier.Valid(request, []byte(body), now))
	})

	t.Run("query only alongside body", func(t *testing.T) {
		t.Parallel()

		verifier, err := New([]byte("secret"), Options{
			Algorithm:         "sha256",
			SignatureHeader:   "X-Signature",
			SignatureEncoding: "hex",
			MessageFormat:     "{query}\n{body}",
		})
		require.NoError(t, err)

		request := httptest.NewRequest(http.MethodPost, "/hmac", nil)
		request.Header.Set("X-Signature", signRequestMessage("\n"+body))
		assert.True(t, verifier.Valid(request, []byte(body), now))
		request.URL.RawQuery = "q=1"
		assert.False(t, verifier.Valid(request, []byte(body), now))
	})
}

// signRequestMessage calculates an independent signature for a literal test message.
func signRequestMessage(message string) string {
	mac := hmac.New(sha256.New, []byte("secret"))
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}
