package api

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

// statusRecorder captures the status code and response size for the access
// log. Handlers here only use Write/WriteHeader — no Flusher/Hijacker needed.
type statusRecorder struct {
	http.ResponseWriter
	status int
	size   int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	n, err := r.ResponseWriter.Write(b)
	r.size += n
	return n, err
}

// accessLog wraps the mux and logs one line per request:
// method, path, status, size, duration, client ip. The IP is resolved from
// the proxy header chain (see ip.go) — RemoteAddr is always the tunnel pod.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		ip, _ := clientIP(r, s.cfg.IPHeaders)
		log.Printf("%s %s %d %s %s %s",
			r.Method, r.URL.Path, rec.status, fmtSize(rec.size),
			time.Since(start).Round(10*time.Microsecond), ip)
	})
}

// fmtSize renders a byte count compactly: 83B, 412kB, 1.2MB.
func fmtSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0fkB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}
