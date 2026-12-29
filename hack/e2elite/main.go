// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

// Command e2elite checks the probe against real traffic on the running kernel,
// without Kubernetes. Run as root in a privileged container with its own
// cgroup namespace: it creates a fake kubepods/pod…/<container> cgroup, starts
// the probe binary (path in argv[1]), moves itself into that cgroup, serves and
// calls HTTP on two non-loopback addresses, and prints the probe's output.
//
// Traffic: 200 fast requests (5 ms handler), then 40 requests whose client
// times out at 100 ms while the handler keeps working for 300 ms, then 10
// whose handler closes the connection after 30 ms. On a raw TCP port, 20
// connections end with a 5-byte goodbye closed 5 ms later (goodbyes, not
// abandonments), and 20 close 5 ms after a 40-byte request (abandonments).
// Before the probe starts, it opens keep-alive connections (dialBeforeProbe)
// and sends one request on each; after, beforeReqs more. Both ends of the
// HTTP/1.1 ones must be measured; the raw ones must stay unknown. It checks the
// final totals and exits 1 when they are off.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

const (
	clientIP = "10.123.0.1"
	serverIP = "10.123.0.2"
	podUID   = "11111111-2222-3333-4444-555555555555"
	ctrID    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Connections opened before the probe, and the servers they go to
	// (dialBeforeProbe); beforeReqs requests are sent on each after the
	// probe starts.
	portHTTP       = 8082
	portRaw        = 8083
	portBlocking   = 8084
	portRedisReply = 8085
	portReader     = 8086
	nHTTP          = 10
	nBlocking      = 5
	nRaw           = 5
	nRedisReply    = 5
	nReader        = 5
	beforeReqs     = 10

	getA    = "GET /a HTTP/1.1\r\nHost: e2elite\r\n\r\n"
	redisOK = "+OK\r\n" // a Redis simple-string reply
)

// doneKey names a completion histogram in the final totals.
type doneKey struct {
	port    uint16
	kind    uint8
	unknown bool
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2elite:", err)
		os.Exit(1)
	}
}

// serveBlocking serves HTTP/1.1 on portBlocking from blocking sockets, as a
// thread-per-connection server does: its read is entered before the next
// request arrives.
func serveBlocking() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	must(err)
	must(syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
	addr := syscall.SockaddrInet4{Port: portBlocking}
	copy(addr.Addr[:], net.ParseIP(serverIP).To4())
	must(syscall.Bind(fd, &addr))
	must(syscall.Listen(fd, 16))
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	go func() {
		for {
			c, _, err := syscall.Accept(fd)
			if err != nil {
				return
			}
			go func() {
				defer syscall.Close(c)
				buf := make([]byte, 4096)
				var req []byte
				for {
					n, err := syscall.Read(c, buf)
					if err != nil || n <= 0 {
						return
					}
					req = append(req, buf[:n]...)
					for {
						i := bytes.Index(req, []byte("\r\n\r\n"))
						if i < 0 {
							break
						}
						req = req[i+4:]
						time.Sleep(2 * time.Millisecond)
						if _, err := syscall.Write(c, resp); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
}

// readResponse reads one whole HTTP response from r.
func readResponse(r *bufio.Reader) error {
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return err
}

// httpGet sends one GET /a on rw and reads the whole response.
func httpGet(rw *bufio.ReadWriter) error {
	if _, err := rw.WriteString(getA); err != nil {
		return err
	}
	if err := rw.Flush(); err != nil {
		return err
	}
	return readResponse(rw.Reader)
}

// sendLine returns a call that sends line on rw and checks for a Redis "+OK".
func sendLine(line string) func(*bufio.ReadWriter) error {
	return func(rw *bufio.ReadWriter) error {
		if _, err := rw.WriteString(line); err != nil {
			return err
		}
		if err := rw.Flush(); err != nil {
			return err
		}
		reply, err := rw.ReadString('\n')
		if err == nil && reply != redisOK {
			err = fmt.Errorf("reply %q, want %q", reply, redisOK)
		}
		return err
	}
}

// serveLines answers every line it reads on port with redisOK.
func serveLines(port int) {
	ln, err := net.Listen("tcp", net.JoinHostPort(serverIP, strconv.Itoa(port)))
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					if _, err := r.ReadString('\n'); err != nil {
						return
					}
					time.Sleep(2 * time.Millisecond)
					_, _ = c.Write([]byte(redisOK))
				}
			}()
		}
	}()
}

// readerThreadGet dials port from a blocking socket whose reader goroutine is
// always blocked in read, as a client with a reader thread is, 16 bytes at a
// time so a reply takes several reads. It returns a call that sends one GET /a
// once the reader is blocked, and reads the whole response.
func readerThreadGet(port int) func() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	must(err)
	local := syscall.SockaddrInet4{}
	copy(local.Addr[:], net.ParseIP(clientIP).To4())
	must(syscall.Bind(fd, &local))
	remote := syscall.SockaddrInet4{Port: port}
	copy(remote.Addr[:], net.ParseIP(serverIP).To4())
	must(syscall.Connect(fd, &remote))
	pr, pw := io.Pipe()
	go func() {
		buf := make([]byte, 16)
		for {
			n, err := syscall.Read(fd, buf)
			if err != nil || n <= 0 {
				pw.CloseWithError(io.ErrUnexpectedEOF)
				return
			}
			if _, err := pw.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	r := bufio.NewReader(pr)
	return func() error {
		time.Sleep(5 * time.Millisecond)
		if _, err := syscall.Write(fd, []byte(getA)); err != nil {
			return err
		}
		return readResponse(r)
	}
}

// dialBeforeProbe starts the servers and opens the connections made before the
// probe, sending one request on each: to a Go HTTP/1.1 server (portHTTP); to
// one that blocks in read (portBlocking), waiting between requests so it is
// blocked when the next one arrives; from a client with a reader thread to a
// Go server (portReader); and to two line servers, with a Redis inline
// command, a line with no HTTP version (portRaw), and with an HTTP/1.1 request
// line that gets a Redis reply (portRedisReply). It returns one call per
// connection.
func dialBeforeProbe(dialer *net.Dialer) []func() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
		fmt.Fprint(w, "ok")
	})
	for _, port := range []int{portHTTP, portReader} {
		ln, err := net.Listen("tcp", net.JoinHostPort(serverIP, strconv.Itoa(port)))
		must(err)
		go http.Serve(ln, mux)
	}
	serveBlocking()
	serveLines(portRaw)
	serveLines(portRedisReply)
	var calls []func() error
	dial := func(port, n int, gap time.Duration, call func(*bufio.ReadWriter) error) {
		for i := 0; i < n; i++ {
			c, err := dialer.Dial("tcp", net.JoinHostPort(serverIP, strconv.Itoa(port)))
			must(err)
			rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
			calls = append(calls, func() error {
				time.Sleep(gap)
				return call(rw)
			})
		}
	}
	dial(portHTTP, nHTTP, 0, httpGet)
	dial(portBlocking, nBlocking, 5*time.Millisecond, httpGet)
	dial(portRaw, nRaw, 0, sendLine("SET key value\r\n"))
	dial(portRedisReply, nRedisReply, 0, sendLine("GET /x HTTP/1.1\r\n"))
	for i := 0; i < nReader; i++ {
		calls = append(calls, readerThreadGet(portReader))
	}
	for _, call := range calls {
		must(call())
	}
	return calls
}

func main() {
	probeBin := os.Args[1]
	for _, ip := range []string{clientIP, serverIP} {
		out, err := exec.Command("ip", "addr", "add", ip+"/32", "dev", "lo").CombinedOutput()
		if err != nil && !strings.Contains(string(out), "exists") {
			must(fmt.Errorf("ip addr add %s: %v %s", ip, err, out))
		}
	}
	root := "/sys/fs/cgroup"
	cg := filepath.Join(root, "kubepods", "pod"+podUID, ctrID)
	must(os.MkdirAll(cg, 0o755))
	must(os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644))
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientIP)}}
	old := dialBeforeProbe(dialer)

	// The probe runs outside the pod's cgroup.
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	must(err)
	now := time.Now()
	probe := exec.Command(probeBin)
	probe.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: rootFD}
	probe.Env = append(os.Environ(),
		"KD_SESSION=e2elite", "KD_NODE=local", "KD_CGROUP_ROOT="+root,
		"KD_COUNT_START="+strconv.FormatInt(now.Add(2*time.Second).UnixNano(), 10),
		"KD_END="+strconv.FormatInt(now.Add(22*time.Second).UnixNano(), 10),
		"KD_PERIOD=2s",
		`KD_PODS={"`+podUID+`":{"ports":[8080,8081,8082,8083,8084,8085,8086]}}`)
	out, err := probe.StdoutPipe()
	must(err)
	probe.Stderr = os.Stderr
	must(probe.Start())
	// Traffic starts once the probe is attached (its header line) and
	// counting has started, however long loading took.
	attached := make(chan struct{})
	copied := make(chan struct{})
	totals := map[ /*counter*/ string]uint64{}
	done := map[doneKey]uint64{}
	go func() {
		defer close(copied)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		once := false
		for sc.Scan() {
			os.Stdout.Write(append(sc.Bytes(), '\n'))
			var l wire.Line
			if json.Unmarshal(sc.Bytes(), &l) == nil && l.Type == "final" {
				for _, c := range l.Cov {
					for k, v := range c.C {
						totals[k] += v
					}
				}
				for _, h := range l.Hists {
					if h.Kind != wire.HServerDone && h.Kind != wire.HClientDone {
						continue
					}
					for _, b := range h.B {
						done[doneKey{h.Port, h.Kind, h.Unknown}] += b[1]
					}
				}
			}
			if !once && strings.Contains(sc.Text(), `"type":"header"`) {
				once = true
				close(attached)
			}
		}
	}()
	select {
	case <-attached:
	case <-time.After(20 * time.Second):
		must(fmt.Errorf("the probe wrote no header in 20 s"))
	}
	time.Sleep(time.Until(now.Add(2*time.Second)) + 200*time.Millisecond)
	for _, call := range old {
		for i := 0; i < beforeReqs; i++ {
			must(call())
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/fast", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond) // ignores the caller leaving
		fmt.Fprint(w, "late")
	})
	mux.HandleFunc("/drop", func(w http.ResponseWriter, r *http.Request) {
		// The callee gives up on the request itself (a server-side timeout):
		// the caller sees EOF. That is a client failure, not an abandonment.
		time.Sleep(30 * time.Millisecond)
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		c, _, err := hj.Hijack()
		if err == nil {
			c.Close()
		}
	})
	ln, err := net.Listen("tcp", serverIP+":8080")
	must(err)
	go http.Serve(ln, mux)

	client := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}, Timeout: 100 * time.Millisecond}
	ctx := context.Background()
	call := func(path string) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+serverIP+":8080"+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	for i := 0; i < 200; i++ {
		_ = call("/fast")
	}
	timeouts := 0
	for i := 0; i < 40; i++ {
		if call("/slow") != nil {
			timeouts++
		}
		time.Sleep(20 * time.Millisecond)
	}
	drops := 0
	for i := 0; i < 10; i++ {
		if call("/drop") != nil {
			drops++
		}
	}
	// Raw TCP: the server answers "Q" requests and reads everything else
	// until the client closes.
	rawLn, err := net.Listen("tcp", serverIP+":8081")
	must(err)
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if buf[0] == 'Q' && n > 0 {
						_, _ = c.Write([]byte("ok\n"))
					}
				}
			}()
		}
	}()
	raw := func(last []byte) {
		c, err := dialer.Dial("tcp", serverIP+":8081")
		must(err)
		_, _ = c.Write([]byte("Q" + strings.Repeat("q", 39)))
		_, _ = c.Read(make([]byte, 16))
		_, _ = c.Write(last)
		time.Sleep(5 * time.Millisecond)
		c.Close()
	}
	for i := 0; i < 20; i++ {
		raw([]byte{'X', 0, 0, 0, 4}) // PostgreSQL Terminate
	}
	for i := 0; i < 20; i++ {
		raw([]byte("S" + strings.Repeat("s", 39))) // no answer: abandoned after 5 ms
	}
	fmt.Fprintf(os.Stderr, "e2elite: client saw %d timeouts and %d dropped connections\n", timeouts, drops)
	<-copied
	must(probe.Wait())
	want := map[string]uint64{"abandonments": 60, "caller_left": 60, "failures": 10,
		"adopted_http1": 2 * (nHTTP + nBlocking + nReader)}
	bad := false
	for k, v := range want {
		if totals[k] != v {
			fmt.Fprintf(os.Stderr, "e2elite: FAIL %s = %d, want %d\n", k, totals[k], v)
			bad = true
		}
	}
	// Each goodbye is seen by the client and by the server.
	if totals["goodbye_closes"] < 40 {
		fmt.Fprintf(os.Stderr, "e2elite: FAIL goodbye_closes = %d, want at least 40\n", totals["goodbye_closes"])
		bad = true
	}
	// The server end skips its first exchange after adoption; the client end,
	// adopted one response later, skips its second.
	serverDone, clientDone := uint64(beforeReqs-1), uint64(beforeReqs-2)
	for _, c := range []struct {
		name string
		key  doneKey
		want uint64
	}{
		{"Go HTTP/1.1 server end measured", doneKey{portHTTP, wire.HServerDone, false}, nHTTP * serverDone},
		{"Go HTTP/1.1 client end measured", doneKey{portHTTP, wire.HClientDone, false}, nHTTP * clientDone},
		{"Go HTTP/1.1 server end left unknown", doneKey{portHTTP, wire.HServerDone, true}, 0},
		{"Go HTTP/1.1 client end left unknown", doneKey{portHTTP, wire.HClientDone, true}, 0},
		{"blocking HTTP/1.1 server end measured", doneKey{portBlocking, wire.HServerDone, false}, nBlocking * serverDone},
		{"blocking HTTP/1.1 client end measured", doneKey{portBlocking, wire.HClientDone, false}, nBlocking * clientDone},
		{"blocking HTTP/1.1 server end left unknown", doneKey{portBlocking, wire.HServerDone, true}, 0},
		{"raw server end measured", doneKey{portRaw, wire.HServerDone, false}, 0},
		{"raw client end measured", doneKey{portRaw, wire.HClientDone, false}, 0},
		{"raw server end left unknown", doneKey{portRaw, wire.HServerDone, true}, nRaw * serverDone},
		{"raw client end left unknown", doneKey{portRaw, wire.HClientDone, true}, nRaw * clientDone},
		{"Redis-reply server end measured", doneKey{portRedisReply, wire.HServerDone, false}, 0},
		{"Redis-reply client end measured", doneKey{portRedisReply, wire.HClientDone, false}, 0},
		{"Redis-reply server end unknown", doneKey{portRedisReply, wire.HServerDone, true}, nRedisReply * serverDone},
		{"Redis-reply client end unknown", doneKey{portRedisReply, wire.HClientDone, true}, nRedisReply * clientDone},
		{"reader-thread client: server end measured", doneKey{portReader, wire.HServerDone, false}, nReader * serverDone},
		{"reader-thread client: client end measured", doneKey{portReader, wire.HClientDone, false}, nReader * clientDone},
		{"reader-thread client: client end left unknown", doneKey{portReader, wire.HClientDone, true}, 0},
	} {
		if done[c.key] != c.want {
			fmt.Fprintf(os.Stderr, "e2elite: FAIL %s = %d completions, want %d\n", c.name, done[c.key], c.want)
			bad = true
		}
	}
	if bad {
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "e2elite: PASS %v, completions %v\n", totals, done)
}
