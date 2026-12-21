// Package cli parses Hookglass command-line and environment overrides.
package cli

import (
	"net"

	appkitconfig "github.com/containeroo/appkit/config"
	"github.com/containeroo/tinyflags"
)

// Flags holds command-line overrides for the application configuration.
type Flags struct {
	// ConfigFile identifies the optional YAML configuration file.
	ConfigFile string
	// ListenAddress specifies the application HTTP listen address.
	ListenAddress *net.TCPAddr
	// HistoryEnabled exposes the in-memory request history.
	HistoryEnabled bool
	// HistoryLimit bounds the number of retained requests.
	HistoryLimit int
	// ResponseCode selects the status returned after verification.
	ResponseCode int
	// Logging contains diagnostic and access logging settings.
	Logging appkitconfig.Logging
}

// Parse reads Hookglass flags and returns the selected configuration overrides.
func Parse(argv []string, version string) (flags Flags, err error) {
	tf := tinyflags.NewFlagSet("hookglass", tinyflags.ContinueOnError)
	tf.Version(version)
	tf.EnvPrefix("HOOKGLASS_")
	tf.MaxPositional(0)

	tf.StringVar(&flags.ConfigFile, "config", "", "YAML configuration file")
	localhost := net.IPv4(127, 0, 0, 1)
	tf.TCPAddrVar(&flags.ListenAddress, "listen-address", &net.TCPAddr{IP: localhost, Port: 8080}, "Application listen address")

	tf.BoolVar(&flags.HistoryEnabled, "history-enabled", false, "Expose unauthenticated GET and DELETE /requests")
	tf.IntVar(&flags.HistoryLimit, "history-limit", 100, "Maximum number of requests retained in memory").
		Validate(tinyflags.Positive[int]())
	tf.IntVar(&flags.ResponseCode, "response-code", 204, "HTTP status returned for accepted webhooks (200-599)").
		Validate(tinyflags.Between(200, 599))

	finalizeLogging := appkitconfig.RegisterLogging(tf, &flags.Logging)

	if err := tf.Parse(argv); err != nil {
		return flags, err
	}

	finalizeLogging()

	return flags, nil
}
