// go test
package TP3

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// server type
type mirrorSpec struct {
	tag  string
	addr string
	mode uint16
}

// mirror server
type mirrorServer struct {
	spec  mirrorSpec
	svr   *TP3Server
	http  *http.Server
	errCh chan error
}

func runServer(spec mirrorSpec, secret []byte, t *testing.T) (*mirrorServer, error) {
	// initialize server
	ln, err := net.Listen("tcp", spec.addr)
	if err != nil {
		fmt.Printf("%s listen(%s) error: %v\n", spec.tag, spec.addr, err)
		return nil, err
	}
	svr := new(TP3Server)
	if err := svr.Init(spec.mode, secret); err != nil {
		ln.Close()
		fmt.Printf("%s init error: %v\n", spec.tag, err)
		return nil, err
	}

	// HTTP handlers
	mux := http.NewServeMux()
	mux.HandleFunc("/m1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("%s /m1 invalid method: %s", spec.tag, r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		uid, m1, sign, err := svr.NewConn()
		if err != nil {
			t.Errorf("%s /m1 NewConn error: %v", spec.tag, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp := make([]byte, 4+len(m1)+len(sign))
		binary.LittleEndian.PutUint32(resp[0:4], uint32(len(m1)))
		copy(resp[4:], m1)
		copy(resp[4+len(m1):], sign)
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(resp); err != nil {
			t.Errorf("%s /m1 write error (uid=%d): %v", spec.tag, uid, err)
		}
	})

	mux.HandleFunc("/m2", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("%s /m2 invalid method: %s", spec.tag, r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		em2, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("%s /m2 read error: %v", spec.tag, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		uid, m3, err := svr.HandshakeConn(em2)
		if err != nil {
			t.Errorf("%s /m2 HandshakeConn error: %v", spec.tag, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := svr.RegisterConn(uid); err != nil {
			t.Errorf("%s /m2 RegisterConn error (uid=%d): %v", spec.tag, uid, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(m3); err != nil {
			t.Errorf("%s /m2 write error (uid=%d): %v", spec.tag, uid, err)
		}
	})

	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("%s /echo invalid method: %s", spec.tag, r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		reqData, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("%s /echo read error: %v", spec.tag, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		uid, plain, err := svr.Decrypt(reqData)
		if err != nil {
			t.Errorf("%s /echo Decrypt error: %v", spec.tag, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		respData, err := svr.Encrypt(uid, plain)
		if err != nil {
			t.Errorf("%s /echo Encrypt error (uid=%d): %v", spec.tag, uid, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(respData); err != nil {
			t.Errorf("%s /echo write error (uid=%d): %v", spec.tag, uid, err)
		}
		fmt.Printf("[%s] %s echoed successfully\n", time.Now().Format("15:04:05"), spec.tag)
	})

	mux.HandleFunc("/TP3.js", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, "TP3.js")
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/test.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, "test.html")
	})

	httpSrv := &http.Server{Handler: mux}
	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			fmt.Printf("%s serve error: %v\n", spec.tag, err)
			errCh <- err
		}
	}()

	fmt.Printf("[%s] %s started (mode=0x%04x, GC_TICK=%ds)\n", time.Now().Format("15:04:05"), spec.tag, spec.mode, GC_TICK)
	return &mirrorServer{spec: spec, svr: svr, http: httpSrv, errCh: errCh}, nil
}

func httpPost(client *http.Client, url string, body []byte) ([]byte, int, error) {
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

func runClient(spec mirrorSpec, secret []byte, verify bool, payloads [][]byte, wg *sync.WaitGroup, t *testing.T) {
	defer wg.Done()
	tag := fmt.Sprintf("[CLI %s verify=%v]", spec.addr, verify)
	baseURL := "http://" + spec.addr
	httpCli := &http.Client{Timeout: 60 * time.Second}

	// 1. request M1
	m1Resp, status, err := httpPost(httpCli, baseURL+"/m1", nil)
	if err != nil || status != http.StatusOK {
		t.Errorf("%s /m1 error (status=%d): %v", tag, status, err)
		return
	}
	if len(m1Resp) < 4 {
		t.Errorf("%s /m1 response too short: %d", tag, len(m1Resp))
		return
	}
	m1Len := binary.LittleEndian.Uint32(m1Resp[0:4])
	if uint64(m1Len) > uint64(len(m1Resp)-4) {
		t.Errorf("%s /m1 invalid length: %d (body=%d)", tag, m1Len, len(m1Resp))
		return
	}
	m1 := m1Resp[4 : 4+m1Len]
	sign := m1Resp[4+m1Len:]

	// 2. HandshakeM1 -> send M2
	cli := new(TP3Client)
	cliSecret := secret
	if !verify {
		cliSecret = nil
	}
	em2, err := cli.HandshakeM1(m1, sign, cliSecret, verify)
	if err != nil {
		t.Errorf("%s HandshakeM1 error: %v", tag, err)
		return
	}
	em3, status, err := httpPost(httpCli, baseURL+"/m2", em2)
	if err != nil || status != http.StatusOK {
		t.Errorf("%s /m2 error (status=%d): %v", tag, status, err)
		return
	}

	// 3. HandshakeM3
	if err := cli.HandshakeM3(em3); err != nil {
		t.Errorf("%s HandshakeM3 error: %v", tag, err)
		return
	}
	if cli.Status != STAGE_M3SENT {
		t.Errorf("%s unexpected stage: %d", tag, cli.Status)
		return
	}

	// 4. mirror tests
	for _, p := range payloads {
		encReq, err := cli.Encrypt(p)
		if err != nil {
			t.Errorf("%s Encrypt(%d) error: %v", tag, len(p), err)
			return
		}
		encResp, status, err := httpPost(httpCli, baseURL+"/echo", encReq)
		if err != nil || status != http.StatusOK {
			t.Errorf("%s /echo(%d) error (status=%d): %v", tag, len(p), status, err)
			return
		}
		plain, err := cli.Decrypt(encResp)
		if err != nil {
			t.Errorf("%s Decrypt(%d) error: %v", tag, len(encResp), err)
			return
		}
		match := bytes.Equal(p, plain)
		if !match {
			t.Errorf("%s echo mismatch (%d)", tag, len(p))
			return
		}
		fmt.Printf("[%s] %s (%dB) ok\n", time.Now().Format("15:04:05"), tag, len(p))
	}
	fmt.Printf("[%s] %s done (uid=%d)\n", time.Now().Format("15:04:05"), tag, cli.UID)
}

func TestTP3(t *testing.T) {
	// setup environment
	origTick := GC_TICK
	GC_TICK = 20
	defer func() { GC_TICK = origTick }()
	secret := []byte("1234")
	specs := []mirrorSpec{
		{
			tag:  "[SVR1]",
			addr: "127.0.0.1:8081",
			mode: MAC_SHA3256 | HASH_ARG2_LOW | SYM_GCM1 | ASYM_ECC1,
		},
		{
			tag:  "[SVR2]",
			addr: "127.0.0.1:8082",
			mode: MAC_SHA3512 | HASH_ARG2_ST | SYM_GCMX1 | ASYM_PQC1,
		},
	}
	for _, sp := range specs {
		fmt.Println("http://" + sp.addr)
	}

	// 1. start both servers concurrently
	servers := make([]*mirrorServer, len(specs))
	initErrs := make([]error, len(specs))
	var initWg sync.WaitGroup
	for i, sp := range specs {
		initWg.Add(1)
		go func(idx int, s mirrorSpec) {
			defer initWg.Done()
			servers[idx], initErrs[idx] = runServer(s, secret, t)
		}(i, sp)
	}
	initWg.Wait()

	for i, err := range initErrs {
		if err != nil {
			for _, ms := range servers {
				if ms != nil {
					ms.svr.GC(false)
					ms.http.Close()
				}
			}
			t.Fatalf("%s failed to start: %v", specs[i].tag, err)
		}
	}

	// 2. start 2-minute timer and run all 4 clients concurrently
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	payloads := [][]byte{
		[]byte(""),
		[]byte("hello TP3"),
		bytes.Repeat([]byte("A"), 4*1024*1024),
	}
	var cliWg sync.WaitGroup
	for _, sp := range specs {
		for _, verify := range []bool{true, false} {
			cliWg.Add(1)
			go runClient(sp, secret, verify, payloads, &cliWg, t)
		}
	}
	cliWg.Wait()

	// 3. wait until 2m elapsed, stop GC, wait 22s, then shut down servers
	<-timer.C
	for _, ms := range servers {
		ms.svr.GC(false)
		fmt.Printf("[%s] %s GC stopped\n", time.Now().Format("15:04:05"), ms.spec.tag)
	}
	time.Sleep(22 * time.Second)

	for _, ms := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := ms.http.Shutdown(ctx); err != nil {
			fmt.Printf("%s shutdown error: %v\n", ms.spec.tag, err)
			t.Errorf("%s shutdown error: %v", ms.spec.tag, err)
		}
		cancel()
		if err := <-ms.errCh; err != nil {
			t.Errorf("%s serve error: %v", ms.spec.tag, err)
		}
		fmt.Printf("[%s] %s stopped\n", time.Now().Format("15:04:05"), ms.spec.tag)
	}
}
