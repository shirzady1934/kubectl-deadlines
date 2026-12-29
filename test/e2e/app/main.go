// SPDX-License-Identifier: GPL-3.0-or-later

// Command e2eapp is the ground-truth workload of the kind e2e run: HTTP and
// gRPC servers with a planted latency distribution, and open-loop callers
// with a fixed timeout. Each side prints its own measurements every 10 s as
// one JSON line, which the checker compares with the report.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: e2eapp server|client|grpc-server|grpc-client [flags]")
	}
	switch os.Args[1] {
	case "server":
		server(os.Args[2:])
	case "client":
		client(os.Args[2:])
	case "grpc-server":
		grpcServer(os.Args[2:])
	case "grpc-client":
		grpcClient(os.Args[2:])
	default:
		log.Fatalf("unknown role %q", os.Args[1])
	}
}

// latency is a lognormal body with a uniform tail.
type latency struct {
	Median time.Duration
	Sigma  float64
	Tail   float64
	TMin   time.Duration
	TMax   time.Duration
}

func (l latency) draw() time.Duration {
	if l.Tail > 0 && mrand.Float64() < l.Tail {
		return l.TMin + time.Duration(mrand.Int64N(int64(l.TMax-l.TMin)+1))
	}
	if l.Sigma == 0 {
		return l.Median
	}
	return time.Duration(float64(l.Median) * math.Exp(l.Sigma*mrand.NormFloat64()))
}

func (l latency) override(q url.Values) latency {
	ms := func(k string, d time.Duration) time.Duration {
		if v, err := strconv.ParseFloat(q.Get(k), 64); err == nil {
			return time.Duration(v * float64(time.Millisecond))
		}
		return d
	}
	f := func(k string, d float64) float64 {
		if v, err := strconv.ParseFloat(q.Get(k), 64); err == nil {
			return v
		}
		return d
	}
	return latency{ms("med", l.Median), f("sigma", l.Sigma), f("tail", l.Tail), ms("tmin", l.TMin), ms("tmax", l.TMax)}
}

func latencyFlags(fs *flag.FlagSet) *latency {
	l := &latency{}
	fs.DurationVar(&l.Median, "median", 50*time.Millisecond, "lognormal median")
	fs.Float64Var(&l.Sigma, "sigma", 0.3, "lognormal sigma")
	fs.Float64Var(&l.Tail, "tail", 0, "share of requests in the uniform tail")
	fs.DurationVar(&l.TMin, "tail-min", 0, "tail lower end")
	fs.DurationVar(&l.TMax, "tail-max", 0, "tail upper end")
	return l
}

// rec collects durations and prints percentiles.
type rec struct {
	mu   sync.Mutex
	name string
	d    map[string][]time.Duration
	n    map[string]uint64
}

func newRec(name string) *rec {
	r := &rec{name: name, d: map[string][]time.Duration{}, n: map[string]uint64{}}
	go func() {
		for range time.Tick(10 * time.Second) {
			r.print()
		}
	}()
	return r
}

func (r *rec) add(kind string, d time.Duration) {
	r.mu.Lock()
	r.d[kind] = append(r.d[kind], d)
	r.mu.Unlock()
}

func (r *rec) count(kind string) {
	r.mu.Lock()
	r.n[kind]++
	r.mu.Unlock()
}

func pctl(s []time.Duration, p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), s...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	i := int(math.Ceil(p*float64(len(c)))) - 1
	if i < 0 {
		i = 0
	}
	return float64(c[i]) / float64(time.Millisecond)
}

func (r *rec) print() {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]any{"role": r.name, "t": time.Now().UnixNano()}
	for k, s := range r.d {
		out[k] = map[string]any{"n": len(s), "p50_ms": pctl(s, 0.5), "p99_ms": pctl(s, 0.99)}
	}
	for k, n := range r.n {
		out[k+"_count"] = n
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: []string{"*"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func server(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	addr := fs.String("listen", ":8080", "listen address")
	mode := fs.String("mode", "keep", "keep: finish the work after the caller leaves; stop: stop at once")
	useTLS := fs.Bool("tls", false, "serve TLS (self-signed)")
	h2 := fs.Bool("h2", false, "with -tls, offer h2 in ALPN")
	upstream := fs.String("upstream", "", "URL called before answering")
	upTimeout := fs.Duration("upstream-timeout", time.Second, "timeout of the upstream call")
	lat := latencyFlags(fs)
	_ = fs.Parse(args)
	r := newRec("server")
	up := httpClient(*upTimeout, false, 64)
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		_, _ = io.Copy(io.Discard, req.Body)
		ctx := req.Context()
		var left time.Time
		var leftMu sync.Mutex
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				leftMu.Lock()
				left = time.Now()
				leftMu.Unlock()
			case <-done:
			}
		}()
		status := http.StatusOK
		if *upstream != "" {
			ureq, _ := http.NewRequest("GET", *upstream, nil)
			resp, err := up.Do(ureq)
			if err != nil {
				r.count("upstream_error")
				status = http.StatusGatewayTimeout
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
		d := lat.override(req.URL.Query()).draw()
		if *mode == "stop" {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				r.add("stopped_after_left", 0)
				return
			}
		} else {
			time.Sleep(d)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("ok\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		el := time.Since(start)
		leftMu.Lock()
		l := left
		leftMu.Unlock()
		if !l.IsZero() {
			r.add("responded_after_left", time.Since(l))
		} else {
			r.add("served", el)
		}
	})
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	if *useTLS {
		protos := []string{"http/1.1"}
		if *h2 {
			protos = []string{"h2", "http/1.1"}
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{selfSigned()}, NextProtos: protos}
		if !*h2 {
			srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		log.Fatal(srv.ListenAndServeTLS("", ""))
	}
	log.Fatal(srv.ListenAndServe())
}

func httpClient(timeout time.Duration, h2 bool, idle int) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:        idle,
		MaxIdleConnsPerHost: idle,
		IdleConnTimeout:     90 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:   h2,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	target := fs.String("target", "", "URL")
	rate := fs.Float64("rate", 10, "requests per second (open loop)")
	timeout := fs.Duration("timeout", time.Second, "per-attempt timeout")
	retries := fs.Int("retries", 0, "retries after a timeout")
	h2 := fs.Bool("h2", false, "allow HTTP/2")
	reconnect := fs.Duration("reconnect", 0, "replace the connection pool this often (0: never)")
	_ = fs.Parse(args)
	r := newRec("client")
	var cmu sync.Mutex
	c := httpClient(*timeout, *h2, 256)
	if *reconnect > 0 {
		go func() {
			for range time.Tick(*reconnect) {
				cmu.Lock()
				old := c
				c = httpClient(*timeout, *h2, 256)
				cmu.Unlock()
				time.AfterFunc(2**timeout+time.Second, old.CloseIdleConnections)
			}
		}()
	}
	sem := make(chan struct{}, 2000)
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	for range tick.C {
		select {
		case sem <- struct{}{}:
		default:
			r.count("skipped")
			continue
		}
		go func() {
			defer func() { <-sem }()
			cmu.Lock()
			c := c
			cmu.Unlock()
			for attempt := 0; attempt <= *retries; attempt++ {
				start := time.Now()
				resp, err := c.Get(*target)
				el := time.Since(start)
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						r.add("timeout", el)
						if attempt < *retries {
							r.count("retry")
							continue
						}
						return
					}
					r.count("error")
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				r.add("ok", time.Since(start))
				return
			}
		}()
	}
}

// gRPC: one unary method with hand-written descriptors (no codegen).
type workServer interface {
	Work(context.Context, *wrapperspb.StringValue) (*wrapperspb.StringValue, error)
}

type grpcImpl struct {
	lat latency
	r   *rec
}

func (g *grpcImpl) Work(ctx context.Context, in *wrapperspb.StringValue) (*wrapperspb.StringValue, error) {
	start := time.Now()
	select {
	case <-time.After(g.lat.draw()):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	g.r.add("served", time.Since(start))
	return wrapperspb.String("ok"), nil
}

var grpcDesc = grpc.ServiceDesc{
	ServiceName: "e2e.Svc",
	HandlerType: (*workServer)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "Work",
		Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			in := new(wrapperspb.StringValue)
			if err := dec(in); err != nil {
				return nil, err
			}
			return srv.(workServer).Work(ctx, in)
		},
	}},
}

func grpcServer(args []string) {
	fs := flag.NewFlagSet("grpc-server", flag.ExitOnError)
	addr := fs.String("listen", ":9090", "listen address")
	lat := latencyFlags(fs)
	_ = fs.Parse(args)
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer()
	s.RegisterService(&grpcDesc, &grpcImpl{lat: *lat, r: newRec("grpc-server")})
	log.Fatal(s.Serve(lis))
}

func grpcClient(args []string) {
	fs := flag.NewFlagSet("grpc-client", flag.ExitOnError)
	target := fs.String("target", "", "host:port")
	rate := fs.Float64("rate", 10, "requests per second")
	timeout := fs.Duration("timeout", time.Second, "deadline")
	reconnect := fs.Duration("reconnect", 0, "replace the connection this often (0: never)")
	_ = fs.Parse(args)
	dial := func() *grpc.ClientConn {
		conn, err := grpc.NewClient(*target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			log.Fatal(err)
		}
		return conn
	}
	var cmu sync.Mutex
	conn := dial()
	if *reconnect > 0 {
		go func() {
			for range time.Tick(*reconnect) {
				cmu.Lock()
				old := conn
				conn = dial()
				cmu.Unlock()
				time.AfterFunc(2**timeout+time.Second, func() { old.Close() })
			}
		}()
	}
	r := newRec("grpc-client")
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	for range tick.C {
		cmu.Lock()
		conn := conn
		cmu.Unlock()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			start := time.Now()
			out := new(wrapperspb.StringValue)
			if err := conn.Invoke(ctx, "/e2e.Svc/Work", wrapperspb.String("x"), out); err != nil {
				r.add("error", time.Since(start))
				return
			}
			r.add("ok", time.Since(start))
		}()
	}
}
