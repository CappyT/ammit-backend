// Package config loads all runtime configuration from environment variables.
package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Port       string
	DBDriver   string // sqlite | postgres
	DBDSN      string
	AdminToken string
	HMACSalt   string
	// Ordered proxy-header chain for the real client IP (the service always
	// sits behind Cloudflare/a reverse proxy — RemoteAddr is the proxy).
	IPHeaders []string

	// promotion thresholds — 0 (default) means AUTO: quorums scale with the
	// active population, no tuning; explicit values are the emergency brake.
	MinInstalls    int
	MinIPBuckets   int
	MinAgeHours    int
	NotAIRatio     float64
	AggregateEvery int // minutes, 0 = disabled

	// per-identity daily caps
	CapInstallDay int
	CapIPDay      int

	// anti-DoS
	RateIPPerMin int     // per-ip-bucket token bucket refill
	RateIPBurst  int     // per-ip-bucket burst
	GlobalRPS    int     // whole-service ceiling; beyond it, shed
	MaxConns     int     // concurrent connection cap
	PowBits      int     // mandatory: clamped to >= 8, default 16
	PowTTLSec    int     // PoW timestamp validity window
	SpikePerHour int     // reports/hour on one artist before freezing it
	Sampling     float64 // client report sampling rate served via /v1/config

	// one-shot data import when moving sqlite → postgres
	MigrateFromSQLite string

	// seed + publishing
	SeedPath    string
	SeedURL     string
	GitAPIBase  string
	GitRepo     string
	GitBranch   string
	GitFilepath string
	GitToken    string
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func envFloat(k string, d float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return d
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func Load() Config {
	return Config{
		Port:       env("PORT", "8080"),
		DBDriver:   env("DB_DRIVER", "sqlite"),
		DBDSN:      env("DB_DSN", "/data/ammit.db"),
		AdminToken: env("ADMIN_TOKEN", ""),
		HMACSalt:   env("HMAC_SALT", "dev-salt"),
		IPHeaders:  splitCSV(env("IP_HEADER", "Cf-Connecting-Ip,X-Real-Ip,X-Forwarded-For")),

		MinInstalls:    envInt("MIN_INSTALLS", 0),  // 0 = auto (population-scaled)
		MinIPBuckets:   envInt("MIN_IP_BUCKETS", 0), // 0 = auto
		MinAgeHours:    envInt("MIN_AGE_HOURS", 48),
		NotAIRatio:     envFloat("NOT_AI_RATIO", 0.34),
		AggregateEvery: envInt("AGGREGATE_INTERVAL_MIN", 60),

		CapInstallDay: envInt("CAP_INSTALL_DAY", 30),
		CapIPDay:      envInt("CAP_IP_DAY", 60),

		RateIPPerMin: envInt("RATE_IP_PER_MIN", 10),
		RateIPBurst:  envInt("RATE_IP_BURST", 20),
		GlobalRPS:    envInt("GLOBAL_RPS", 100),
		MaxConns:     envInt("MAX_CONNS", 512),
		// PoW is NOT optional: cost-to-spam must never be zero. This is the
		// FLOOR — the adaptive controller raises difficulty with load.
		PowBits:      max(8, envInt("POW_BITS", 16)),
		PowTTLSec:    envInt("POW_TTL_SEC", 300),
		SpikePerHour: envInt("SPIKE_PER_HOUR", 0), // 0 = auto (relative to hourly traffic)
		Sampling:     envFloat("SAMPLING", 0),     // 0 = auto (load-driven)

		MigrateFromSQLite: env("MIGRATE_FROM_SQLITE", ""),

		SeedPath:    env("SEED_PATH", ""),
		SeedURL:     env("SEED_URL", ""),
		GitAPIBase:  env("GIT_API_BASE", ""),
		GitRepo:     env("GIT_REPO", ""),
		GitBranch:   env("GIT_BRANCH", "main"),
		GitFilepath: env("GIT_FILEPATH", "blocklist.json"),
		GitToken:    env("GIT_TOKEN", ""),
	}
}
