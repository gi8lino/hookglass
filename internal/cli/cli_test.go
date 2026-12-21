package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParse verifies CLI overrides, defaults, and positional argument rejection.
func TestParse(t *testing.T) {
	t.Parallel()

	t.Run("defaults", func(t *testing.T) {
		t.Parallel()

		options, err := Parse(nil, "test")
		require.NoError(t, err)
		assert.Empty(t, options.ConfigFile)
		assert.Equal(t, "127.0.0.1:8080", options.ListenAddress.String())
	})

	t.Run("overrides", func(t *testing.T) {
		t.Parallel()

		options, err := Parse([]string{"--config=examples/snitch.yaml", "--listen-address=:9999"}, "test")
		require.NoError(t, err)
		assert.Equal(t, "examples/snitch.yaml", options.ConfigFile)
		assert.Equal(t, ":9999", options.ListenAddress.String())
	})

	t.Run("rejects positional args", func(t *testing.T) {
		t.Parallel()

		_, err := Parse([]string{"unexpected"}, "test")
		require.Error(t, err)
	})
}

func TestWebhookOptions(t *testing.T) {
	t.Parallel()
	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		options, err := Parse(nil, "test")
		require.NoError(t, err)
		assert.False(t, options.HistoryEnabled)
		assert.Equal(t, 100, options.HistoryLimit)
		assert.Equal(t, 204, options.ResponseCode)
	})
	t.Run("overrides", func(t *testing.T) {
		t.Parallel()
		options, err := Parse([]string{"--history-enabled", "--history-limit=1", "--response-code=429"}, "test")
		require.NoError(t, err)
		assert.True(t, options.HistoryEnabled)
		assert.Equal(t, 1, options.HistoryLimit)
		assert.Equal(t, 429, options.ResponseCode)
	})
	t.Run("rejects zero retention", func(t *testing.T) {
		t.Parallel()
		_, err := Parse([]string{"--history-limit=0"}, "test")
		require.Error(t, err)
	})
	t.Run("rejects informational response", func(t *testing.T) {
		t.Parallel()
		_, err := Parse([]string{"--response-code=199"}, "test")
		require.Error(t, err)
	})
	t.Run("rejects invalid status", func(t *testing.T) {
		t.Parallel()
		_, err := Parse([]string{"--response-code=600"}, "test")
		require.Error(t, err)
	})
}

func TestWebhookEnvironment(t *testing.T) {
	t.Setenv("HOOKGLASS__HISTORY_ENABLED", "true")
	t.Setenv("HOOKGLASS__HISTORY_LIMIT", "7")
	t.Setenv("HOOKGLASS__RESPONSE_CODE", "202")
	options, err := Parse(nil, "test")
	require.NoError(t, err)
	assert.True(t, options.HistoryEnabled)
	assert.Equal(t, 7, options.HistoryLimit)
	assert.Equal(t, 202, options.ResponseCode)
}
