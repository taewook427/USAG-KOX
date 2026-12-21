// test807b : USAG-KOX KeyStore
package KeyStore

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/zalando/go-keyring"
)

const (
	SECURE_LOW  uint32 = 0x0001
	SECURE_MID  uint32 = 0x0002
	SECURE_HIGH uint32 = 0x0003

	HMAC_SHA3256 uint32 = 0x0010

	SYM_GCM1 uint32 = 0x0100
)

var TimeOut int = 120

const bridgeHTML = `
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebAuthn Login</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; padding: 2rem; display: flex; justify-content: center; background: #f6f7f9; color: #1f2328; }
  main { width: 100%; max-width: 420px; background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 1.5rem; box-sizing: border-box; }
  h1 { margin: 0 0 0.5rem; font-size: 1.2rem; }
  p { margin: 0 0 1rem; font-size: 0.95rem; color: #57606a; word-break: break-all; }
  .btns { display: flex; flex-direction: column; gap: 0.5rem; }
  button { padding: 0.7rem 1rem; font-size: 0.95rem; border: 1px solid #d0d7de; border-radius: 6px; background: #f6f8fa; cursor: pointer; }
  button.primary { background: #1f883d; border-color: #1f883d; color: #fff; }
  button:disabled { opacity: 0.6; cursor: not-allowed; }
  #status { margin-top: 1rem; font-size: 0.9rem; white-space: pre-wrap; word-break: break-word; }
  #status.err { color: #cf222e; }
</style>
</head>

<body>
<main>
  <h1 id="title"></h1>
  <p id="desc"></p>
  <div class="btns" id="actions"></div>
  <div id="status"></div>
</main>

<script type="application/json" id="cfg">__CONFIG__</script>
<script nonce="__NONCE__">
(() => {
  history.replaceState(null, "", "/");
  const cfg = JSON.parse(document.getElementById("cfg").textContent);
  const titleEl = document.getElementById("title");
  const descEl = document.getElementById("desc");
  const actionsEl = document.getElementById("actions");
  const statusEl = document.getElementById("status");
  let sent = false;

  const B64toBytes = (s) => {
    const b = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b.length % 4 ? "=".repeat(4 - (b.length % 4)) : "";
    const bin = atob(b + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  const BytesToB64 = (buf) => {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  };

  const getAndEval = async (allowCredentials) => {
    const pk = {
      rpId: "localhost",
      challenge: B64toBytes(allowCredentials ? cfg.challenge2 : cfg.challenge),
      userVerification: cfg.uv,
      timeout: cfg.timeoutMs,
      extensions: {
        prf: { eval: { first: B64toBytes(cfg.salt) } },
      },
    };
    if (allowCredentials) pk.allowCredentials = allowCredentials;
    const cred = await navigator.credentials.get({ publicKey: pk });
    if (!cred) throw new Error("authentication cancelled");
    const ext = cred.getClientExtensionResults();
    const out = ext && ext.prf && ext.prf.results && ext.prf.results.first;
    if (!out) throw new Error("authenticator did not return WebAuthn PRF output");
    return { prf: out, credId: cred.rawId };
  };

  const createAndEval = async () => {
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "KeyStore", id: "localhost" },
        user: {
          id: B64toBytes(cfg.userId),
          name: cfg.label,
          displayName: cfg.displayName,
        },
        challenge: B64toBytes(cfg.challenge),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          residentKey: "required",
          requireResidentKey: true,
          userVerification: cfg.uv,
        },
        timeout: cfg.timeoutMs,
        extensions: {
          prf: { eval: { first: B64toBytes(cfg.salt) } },
        },
      },
    });
    if (!cred) throw new Error("credential creation cancelled");
    const ext = cred.getClientExtensionResults();
    const prf = ext && ext.prf;
    if (prf && prf.results && prf.results.first) return { prf: prf.results.first, credId: cred.rawId };
    if (!prf || !prf.enabled) throw new Error("authenticator does not support WebAuthn PRF");
    SetStatus("Passkey registered. Please authorize once more to complete...");
    return getAndEval([{ type: "public-key", id: cred.rawId }]);
  };

  const send = async (payload) => {
    if (sent) return;
    sent = true;
    const res = await fetch("/result", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Bridge-Token": cfg.token,
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error("process rejected response (" + res.status + ")");
  };

  const run = async (fn) => {
    DisableAll();
    SetStatus("Awaiting authenticator response...");
    try {
      const { prf: prfOut, credId } = await fn();
      const prfBytes = prfOut instanceof ArrayBuffer ? new Uint8Array(prfOut) : new Uint8Array(prfOut.buffer, prfOut.byteOffset, prfOut.byteLength);
      const mask = B64toBytes(cfg.mask);
      if (prfBytes.length !== mask.length) throw new Error("unexpected PRF length");
      const masked = new Uint8Array(prfBytes.length);
      for (let i = 0; i < prfBytes.length; i++) masked[i] = prfBytes[i] ^ mask[i];
      await send({ prf: BytesToB64(masked), credId: BytesToB64(credId) });
      SetStatus("Completion successful. You may close this window.");
    } catch (e) {
      const msg = e && e.message ? e.message : String(e);
      SetStatus("Failure: " + msg, true);
      try { await send({ error: msg }); } catch (_) {}
    }
  };

  const addBtn = (text, cls, onClick) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = text;
    if (cls) btn.className = cls;
    btn.addEventListener("click", onClick);
    actionsEl.appendChild(btn);
  };

  const SetStatus = (msg, isErr) => {
    statusEl.textContent = msg;
    statusEl.className = isErr ? "err" : "";
  };

  const DisableAll = () => {
    for (const btn of actionsEl.querySelectorAll("button")) btn.disabled = true;
  };

  descEl.textContent = cfg.displayName;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    const msg = "WebAuthn is not supported in this browser";
    SetStatus(msg, true);
    send({ error: msg }).catch(() => {});
    return;
  }

  if (cfg.mode === "set") {
    titleEl.textContent = "Save Passkey";
    addBtn("Register New Passkey", "primary", () => run(createAndEval));
    addBtn("Save with Existing Passkey", "", () => run(() => getAndEval(null)));
  } else {
    titleEl.textContent = "Use Passkey";
    const allow = cfg.credId ? [{ type: "public-key", id: B64toBytes(cfg.credId) }] : null;
    addBtn("Authenticate with Passkey", "primary", () => run(() => getAndEval(allow)));
  }
  addBtn("Cancel", "", () => {
    DisableAll();
    SetStatus("Cancelled.", true);
    send({ error: "user cancelled" }).catch(() => {});
  });
})();
</script>
</body>
</html>`

// ===== common helper =====
type BridgeData struct {
	Prf    []byte `json:"prf"`
	CredID []byte `json:"credId"`
	Err    string `json:"error"`
}

type BridgeRes struct {
	Prf    []byte
	CredID []byte
	Err    error
}

type BridgeCfg struct {
	Mode        string `json:"mode"`
	UV          string `json:"uv"`
	Label       string `json:"label"`
	DisplayName string `json:"displayName"`
	Challenge   string `json:"challenge"`
	Challenge2  string `json:"challenge2"`
	UserID      string `json:"userId"`
	Salt        string `json:"salt"`
	Mask        string `json:"mask"`
	CredID      string `json:"credId,omitempty"`
	Token       string `json:"token"`
	TimeoutMs   int    `json:"timeoutMs"`
}

func escapeStr(raw string) string {
	if raw == "" {
		return "%"
	}
	const hexDigits = "0123456789ABCDEF"
	var buf bytes.Buffer
	for i := range len(raw) {
		if ch := raw[i]; ch < 0x20 || ch == 0x7F || ch == '%' || ch == ':' {
			buf.Write([]byte{'%', hexDigits[ch>>4], hexDigits[ch&0x0F]})
		} else {
			buf.WriteByte(ch)
		}
	}
	return buf.String()
}

func isValidCfg(cfg uint32) bool {
	var requireEnc bool
	switch cfg & 0x000F {
	case SECURE_LOW:
		requireEnc = false
	case SECURE_MID, SECURE_HIGH:
		requireEnc = true
	default:
		return false
	}
	switch cfg & 0x00F0 {
	case 0:
		if requireEnc {
			return false
		}
	case HMAC_SHA3256:
		if !requireEnc {
			return false
		}
	default:
		return false
	}
	switch cfg & 0x0F00 {
	case 0:
		if requireEnc {
			return false
		}
	case SYM_GCM1:
		if !requireEnc {
			return false
		}
	default:
		return false
	}
	return true
}

func serveHTTP(w http.ResponseWriter, r *http.Request, expectedHost string, token string, cspNonce string, pageData []byte, done func(prf []byte, credID []byte, err error) bool) {
	// set security headers
	if r.Host != expectedHost {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	switch r.URL.Path {
	case "/favicon.ico": // no favicon
		w.WriteHeader(http.StatusNoContent)

	case "/": // main page
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+cspNonce+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(pageData)

	case "/result": // return API
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Origin") != "http://"+expectedHost {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Bridge-Token")), []byte(token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		// parse prf + error
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		payload := new(BridgeData)
		if err := dec.Decode(&payload); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		// deliver result
		if payload.Err == "" {
			if len(payload.Prf) != 32 { // expect PRF to be 32B
				http.Error(w, "invalid PRF", http.StatusBadRequest)
				return
			}
			if len(payload.CredID) == 0 || len(payload.CredID) > 1024 {
				http.Error(w, "invalid CredID", http.StatusBadRequest)
				return
			}
			if !done(payload.Prf, payload.CredID, nil) {
				Bencrypt.Clear(payload.Prf)
				http.Error(w, "already completed", http.StatusConflict)
				return
			}
		} else {
			if !done(nil, nil, errors.New(payload.Err)) {
				http.Error(w, "already completed", http.StatusConflict)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))

	default:
		http.NotFound(w, r)
	}
}

func openBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	case "darwin":
		cmd = exec.Command("open", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { cmd.Wait() }()
	return nil
}

// ===== keyring save format =====
type Record struct {
	Config uint32 `json:"cfg"`
	Random []byte `json:"rand"`
	CredID []byte `json:"credId"`
	Data   []byte `json:"data"` // raw secret or encrypted payload
}

func (r *Record) Load(service string, user string) error {
	raw, err := keyring.Get(escapeStr(service), escapeStr(user))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(r); err != nil {
		return err
	}
	if !isValidCfg(r.Config) {
		return errors.New("invalid record")
	}
	return nil
}

func (r *Record) Save(service string, user string) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return keyring.Set(escapeStr(service), escapeStr(user), string(data))
}

func (r *Record) Encrypt(service string, pskey []byte, secret []byte) error {
	var err error
	mm := new(Bencrypt.MacMaster)
	switch r.Config & 0x00F0 {
	case HMAC_SHA3256:
		mm.Init("sha3256")
		pskey, err = mm.HMAC(pskey, []byte("webauthn-prf:"+service))
		defer Bencrypt.Clear(pskey)
		if err != nil {
			return err
		}
	}

	sm := new(Bencrypt.SymMaster)
	switch r.Config & 0x0F00 {
	case SYM_GCM1:
		sm.Init("gcm1", pskey)
		r.Data, err = sm.EnBin(secret)
		if err != nil {
			return err
		}
	default:
		r.Data = bytes.Clone(secret)
	}
	return nil
}

func (r *Record) Decrypt(service string, pskey []byte) ([]byte, error) {
	var err error
	mm := new(Bencrypt.MacMaster)
	switch r.Config & 0x00F0 {
	case HMAC_SHA3256:
		mm.Init("sha3256")
		pskey, err = mm.HMAC(pskey, []byte("webauthn-prf:"+service))
		defer Bencrypt.Clear(pskey)
		if err != nil {
			return nil, err
		}
	}

	sm := new(Bencrypt.SymMaster)
	switch r.Config & 0x0F00 {
	case SYM_GCM1:
		sm.Init("gcm1", pskey)
		return sm.DeBin(r.Data)
	default:
		return bytes.Clone(r.Data), nil
	}
}

func (r *Record) Clear() {
	r.Config = 0
	Bencrypt.Clear(r.Random)
	Bencrypt.Clear(r.CredID)
	Bencrypt.Clear(r.Data)
}

// ===== main functions =====
func Set(lvl uint32, service string, user string, secret []byte, callback func(err error)) {
	go func() {
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
			if callback != nil {
				callback(err)
			}
		}()
		err = runSet(lvl, service, user, bytes.Clone(secret))
	}()
}

func Get(service string, user string, callback func(secret []byte, err error)) {
	go func() {
		var secret []byte
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
			if callback != nil {
				callback(secret, err)
			}
		}()
		secret, err = runGet(service, user)
	}()
}

func Delete(service string, user string) error {
	return keyring.Delete(escapeStr(service), escapeStr(user))
}

func Rename(service string, olduser string, newuser string) error {
	// load old record
	escSvc, escOld, escNew := escapeStr(service), escapeStr(olduser), escapeStr(newuser)
	raw, err := keyring.Get(escSvc, escOld)
	if err != nil {
		return err
	}
	if escOld == escNew {
		return nil
	}

	// store new record
	if _, err := keyring.Get(escSvc, escNew); err == nil {
		return errors.New("target user already exists")
	} else if !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	if err := keyring.Set(escSvc, escNew, raw); err != nil {
		return err
	}

	// delete old record
	return keyring.Delete(escSvc, escOld)
}

func runSet(lvl uint32, service string, user string, secret []byte) error {
	var rec Record
	defer rec.Clear()
	if isValidCfg(lvl) {
		rec.Config = lvl
	} else {
		return errors.New("invalid security config")
	}

	switch lvl & 0x000F {
	case SECURE_LOW: // no encryption
		if err := rec.Encrypt(service, nil, secret); err != nil {
			return err
		}
		return rec.Save(service, user)

	case SECURE_MID, SECURE_HIGH: // encryption with WebAuthn PRF
		rec.Random = Bencrypt.Random(32) // random salt for key derivation
		uv := "discouraged"
		if lvl&0x000F == SECURE_HIGH {
			uv = "required"
		}
		escSvc, escUser := escapeStr(service), escapeStr(user)
		salt := make([]byte, 0, len(escSvc)+1+len(rec.Random))
		salt = append(salt, escSvc...)
		salt = append(salt, ':')
		salt = append(salt, rec.Random...)

		// get PRF key from WebAuthn bridge
		pskey, credID, err := runBridge("set", uv, escSvc+":"+escUser, service+" ("+user+")", salt, nil)
		if err != nil {
			return err
		}
		defer Bencrypt.Clear(pskey)
		rec.CredID = credID
		if err = rec.Encrypt(service, pskey, secret); err != nil {
			return err
		}
		return rec.Save(service, user)

	default:
		return errors.New("invalid security level")
	}
}

func runGet(service string, user string) ([]byte, error) {
	var rec Record
	defer rec.Clear()
	if err := rec.Load(service, user); err != nil {
		return nil, err
	}

	switch rec.Config & 0x000F {
	case SECURE_LOW: // no encryption
		return rec.Decrypt(service, nil)

	case SECURE_MID, SECURE_HIGH: // encryption with WebAuthn PRF
		if len(rec.Random) == 0 {
			return nil, errors.New("invalid record")
		}
		uv := "discouraged"
		if (rec.Config & 0x000F) == SECURE_HIGH {
			uv = "required"
		}
		escSvc, escUser := escapeStr(service), escapeStr(user)
		salt := make([]byte, 0, len(escSvc)+1+len(rec.Random))
		salt = append(salt, escSvc...)
		salt = append(salt, ':')
		salt = append(salt, rec.Random...)

		// get PRF key from WebAuthn bridge
		pskey, _, err := runBridge("get", uv, escSvc+":"+escUser, service+" ("+user+")", salt, rec.CredID)
		if err != nil {
			return nil, err
		}
		defer Bencrypt.Clear(pskey)
		return rec.Decrypt(service, pskey)

	default:
		return nil, errors.New("invalid security level")
	}
}

func runBridge(mode string, uv string, label string, displayName string, salt []byte, credID []byte) ([]byte, []byte, error) {
	// validate parameters
	if TimeOut <= 0 {
		return nil, nil, errors.New("invalid timeout")
	}
	if mode != "set" && mode != "get" {
		return nil, nil, errors.New("invalid bridge mode")
	}
	if uv != "discouraged" && uv != "required" {
		return nil, nil, errors.New("invalid user verification")
	}

	// initialize random values
	raw := Bencrypt.Random(32 + 16 + 32 + 32 + 32 + 32)
	defer Bencrypt.Clear(raw)
	token := base64.RawURLEncoding.EncodeToString(raw[0:32])
	cspNonce := base64.RawURLEncoding.EncodeToString(raw[32:48])
	challenge := raw[48:80]
	challenge2 := raw[80:112]
	userID := raw[112:144]
	mask := raw[144:176]

	// prepare bridge page data
	cfg := BridgeCfg{
		Mode:        mode,
		UV:          uv,
		Label:       label,
		DisplayName: displayName,
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge),
		Challenge2:  base64.RawURLEncoding.EncodeToString(challenge2),
		UserID:      base64.RawURLEncoding.EncodeToString(userID),
		Salt:        base64.RawURLEncoding.EncodeToString(salt),
		Mask:        base64.RawURLEncoding.EncodeToString(mask),
		CredID:      base64.RawURLEncoding.EncodeToString(credID),
		Token:       token,
		TimeoutMs:   TimeOut * 1000,
	}
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	pageData := bytes.Replace([]byte(bridgeHTML), []byte("__NONCE__"), []byte(cspNonce), 1)
	pageData = bytes.Replace(pageData, []byte("__CONFIG__"), cfgJSON, 1)

	// start localhost HTTP server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	addr := ln.Addr().(*net.TCPAddr)
	expectedHost := fmt.Sprintf("localhost:%d", addr.Port)
	targetURL := fmt.Sprintf("http://%s/?t=%s", expectedHost, token)

	// setup result channel and once-only delivery
	resCh := make(chan BridgeRes, 1)
	var once sync.Once
	deliver := func(prf []byte, credID []byte, e error) bool {
		accepted := false
		once.Do(func() {
			accepted = true
			resCh <- BridgeRes{Prf: prf, CredID: credID, Err: e}
		})
		return accepted
	}

	// start HTTP server
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serveHTTP(w, r, expectedHost, token, cspNonce, pageData, deliver)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	// serve in background and capture errors
	srvErrCh := make(chan error, 1)
	go func() {
		if e := srv.Serve(ln); e != nil && !errors.Is(e, http.ErrServerClosed) {
			srvErrCh <- e
		}
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	// open browser, set timeout
	if err = openBrowser(targetURL); err != nil {
		return nil, nil, err
	}
	timer := time.NewTimer(time.Duration(TimeOut) * time.Second)
	defer timer.Stop()
	select {
	case res := <-resCh:
		if res.Err != nil {
			return nil, nil, res.Err
		}
		for i := range res.Prf {
			res.Prf[i] ^= mask[i]
		}
		return res.Prf, res.CredID, nil
	case e := <-srvErrCh:
		return nil, nil, e
	case <-timer.C:
		return nil, nil, errors.New("webauthn bridge timeout")
	}
}
