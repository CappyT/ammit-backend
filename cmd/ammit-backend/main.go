// ammit-backend — community report API for the Ammit extension.
// Zero-framework net/http, pluggable sqlite/postgres store, DoS-hardened.
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/CappyT/ammit-backend/internal/api"
	"github.com/CappyT/ammit-backend/internal/config"
	"github.com/CappyT/ammit-backend/internal/publish"
	"github.com/CappyT/ammit-backend/internal/store"
)

// limitedListener caps concurrent connections: a cheap, dependency-free
// netutil.LimitListener (slots via buffered channel).
type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}

type limitedConn struct {
	net.Conn
	release func()
	closed  bool
}

func (c *limitedConn) Close() error {
	if !c.closed {
		c.closed = true
		defer c.release()
	}
	return c.Conn.Close()
}

func main() {
	cfg := config.Load()

	st, err := store.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		log.Fatalf("store: %v", err)
	}

	// One-shot sqlite → postgres upgrade: point MIGRATE_FROM_SQLITE at the old
	// DB file while running on postgres; the import only touches an empty target.
	if cfg.MigrateFromSQLite != "" {
		if err := st.ImportFromSQLite(cfg.MigrateFromSQLite); err != nil {
			log.Fatalf("sqlite import: %v", err)
		}
	}

	seed, err := publish.LoadSeed(cfg)
	if err != nil {
		log.Fatalf("seed: %v", err)
	}
	if len(seed.Artists) == 0 {
		log.Println("WARNING: empty seed (no SEED_PATH/SEED_URL) — artifact will be crowd-only")
	}

	srv := api.New(cfg, st, seed)

	// The published artifact lives in the store and survives restarts, so a
	// freshly loaded seed would sit unused until the next aggregate tick.
	// Republish once at startup: a pod restart IS the seed-refresh mechanism.
	if _, err := publish.Publish(cfg, st, seed); err != nil {
		log.Printf("publish: startup error: %v", err)
	}

	if cfg.AggregateEvery > 0 {
		go func() {
			for range time.Tick(time.Duration(cfg.AggregateEvery) * time.Minute) {
				srv.Aggregate()
			}
		}()
	}

	ln, err := net.Listen("tcp", ":"+cfg.Port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if cfg.MaxConns > 0 {
		ln = &limitedListener{Listener: ln, slots: make(chan struct{}, cfg.MaxConns)}
	}

	// Slowloris-resistant server: tight header/read deadlines, bounded
	// write/idle, small header cap. Body caps are per-handler.
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Printf("[ammit-backend] :%s driver=%s pow=%dbits global=%drps conns=%d\n",
		cfg.Port, cfg.DBDriver, cfg.PowBits, cfg.GlobalRPS, cfg.MaxConns)
	log.Fatal(httpSrv.Serve(ln))
}
