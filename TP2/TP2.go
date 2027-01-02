// test809b : USAG-KOX TP2
package TP2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
)

// ===== TP2 protocol =====
const MAC_SHA3256 uint8 = 0x01
const MAC_SHA3512 uint8 = 0x02

var TTL_TP2 int64 = 7200 // 2hrs

// Extracts Unix timestamp (seconds, little-endian) from TP2MAC
func GetTime(mac []byte) int64 {
	if len(mac) < 16 {
		return -1
	}
	return int64(binary.LittleEndian.Uint64(mac[8:16]))
}

// Make order map starting from 1, max 255 orders
func MkOrders(orders []string) (map[string]uint8, error) {
	out := make(map[string]uint8)
	var count uint8 = 0
	for _, r := range orders {
		if _, ok := out[r]; ok {
			return out, fmt.Errorf("duplicated order %s", r)
		}
		if count == 255 {
			return out, errors.New("max size 255 exceeded")
		}
		count++
		out[r] = count
	}
	return out, nil
}

type TP2 struct {
	Mode uint8
	Key  []byte // masked

	mask    *Bencrypt.Masker
	mac     *Bencrypt.MacMaster
	hashLen int

	mu    sync.Mutex
	seen  map[uint64]int64
	queue []uint64
	head  int
	count int
}

func (p *TP2) Init(mode uint8, key []byte) error {
	p.mac = new(Bencrypt.MacMaster)
	switch mode {
	case MAC_SHA3256:
		if err := p.mac.Init("sha3256"); err != nil {
			return err
		}
		p.hashLen = 32
	case MAC_SHA3512:
		if err := p.mac.Init("sha3512"); err != nil {
			return err
		}
		p.hashLen = 64
	default:
		return fmt.Errorf("unsupported TP2 mode %x", mode)
	}
	var err error
	p.mask = Bencrypt.GetMasker(-1)
	if len(key) == 0 {
		key = make([]byte, 0) // allowed, but not recommended
	}
	p.Key, err = p.mask.XOR(key)
	if err != nil {
		return err
	}
	p.Mode = mode
	p.seen = make(map[uint64]int64)
	p.queue = make([]uint64, 256)
	p.head = 0
	p.count = 0
	return nil
}

// Signs data, not updates nonce map
func (p *TP2) Sign(order uint8, data []byte) ([]byte, error) {
	// check init validity
	if p.Mode == 0 || p.mask == nil || p.mac == nil {
		return nil, errors.New("TP2 not initialized")
	}
	if data == nil {
		data = []byte{}
	}

	// hash data
	dataHash, err := p.mac.Hash(data)
	if err != nil {
		return nil, err
	}

	// format [mode 1B][order 1B][random 6B][time 8B][hash][hmac]
	out := make([]byte, 16+p.hashLen+p.hashLen)
	out[0] = p.Mode
	out[1] = order
	copy(out[2:8], Bencrypt.Random(6))
	binary.LittleEndian.PutUint64(out[8:16], uint64(time.Now().Unix()))
	copy(out[16:16+p.hashLen], dataHash)

	key, err := p.mask.XOR(p.Key)
	defer Bencrypt.Clear(key)
	if err != nil {
		return nil, err
	}
	sig, err := p.mac.HMAC(key, out[:16+p.hashLen])
	if err != nil {
		return nil, err
	}
	copy(out[16+p.hashLen:], sig)
	return out, nil
}

// Verifies mac, updates nonce map
func (p *TP2) Verify(order uint8, data []byte, mac []byte) (bool, error) {
	// check init and format validity
	if p.Mode == 0 || p.mask == nil || p.mac == nil {
		return false, errors.New("TP2 not initialized")
	}
	if len(mac) != 16+p.hashLen+p.hashLen {
		return false, errors.New("invalid mac format")
	}
	if mac[0] != p.Mode || mac[1] != order {
		return false, errors.New("invalid mode or order")
	}

	// check TTL (abs diff)
	now := time.Now().Unix()
	ts := GetTime(mac)
	if ts < 0 || ts < now-TTL_TP2 || ts > now+TTL_TP2 {
		return false, errors.New("mac expired")
	}

	// make and check nonce
	var buf [8]byte
	copy(buf[:2], mac[8:10])
	copy(buf[2:], mac[2:8])
	nonce := binary.LittleEndian.Uint64(buf[:])

	cutoff := now - TTL_TP2
	p.mu.Lock()
	for p.count > 0 && p.seen[p.queue[p.head]] < cutoff {
		delete(p.seen, p.queue[p.head])
		p.head = (p.head + 1) % len(p.queue)
		p.count--
	}
	if p.count == 0 {
		p.head = 0
	}
	if _, exists := p.seen[nonce]; exists {
		p.mu.Unlock()
		return false, errors.New("replayed nonce")
	}
	p.mu.Unlock()

	// HMAC verification
	key, err := p.mask.XOR(p.Key)
	if err != nil {
		return false, err
	}
	expMAC, err := p.mac.HMAC(key, mac[:16+p.hashLen])
	Bencrypt.Clear(key)
	if err != nil {
		return false, err
	}
	if !hmac.Equal(mac[16+p.hashLen:], expMAC) {
		return false, errors.New("authentication failed")
	}

	// data hash check
	if data == nil {
		data = []byte{}
	}
	dataHash, err := p.mac.Hash(data)
	if err != nil {
		return false, err
	}
	if !hmac.Equal(mac[16:16+p.hashLen], dataHash) {
		return false, errors.New("authentication failed")
	}

	// register nonce, rare nonce race is valid
	p.mu.Lock()
	if _, exists := p.seen[nonce]; !exists {
		if p.count == len(p.queue) {
			newQ := make([]uint64, len(p.queue)*2)
			n := copy(newQ, p.queue[p.head:])
			copy(newQ[n:], p.queue[:p.head])
			p.queue = newQ
			p.head = 0
		}
		p.queue[(p.head+p.count)%len(p.queue)] = nonce
		p.count++
		p.seen[nonce] = ts
	}
	p.mu.Unlock()
	return true, nil
}

// ===== Multiout Logger =====
func RegisterLog(path string, outnm string) {
	var o1 io.Writer = nil
	var o2 io.Writer = nil
	switch outnm {
	case "stdout":
		o1 = os.Stdout
	case "stderr":
		o1 = os.Stderr
	}
	loginst.Close()
	if path != "" {
		loginst.Init(path, TTL_LOG)
		o2 = &loginst
	}
	switch {
	case o1 != nil && o2 != nil:
		log.SetOutput(io.MultiWriter(o1, o2))
	case o1 != nil && o2 == nil:
		log.SetOutput(o1)
	case o1 == nil && o2 != nil:
		log.SetOutput(o2)
	}
	//log.SetFlags(log.LstdFlags | log.Lshortfile)
}

func ClearLog() {
	loginst.Close()
}

var TTL_LOG int = 300 // 5min
var loginst FileLog

type FileLog struct {
	FilePath   string
	FileHandle *os.File
	mu         sync.Mutex

	timeout   time.Duration
	lastUsed  time.Time
	lastFlush time.Time
	timer     *time.Timer
}

func (l *FileLog) Init(path string, timeout int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.FileHandle != nil {
		l.FileHandle.Close()
		l.FileHandle = nil
	}
	l.FilePath = path
	os.MkdirAll(filepath.Dir(l.FilePath), 0o755)
	if timeout <= 0 {
		l.timeout = 5 * time.Minute
	} else {
		l.timeout = time.Duration(timeout) * time.Second // timeout is second
	}
	l.lastUsed = time.Now()
	l.lastFlush = time.Now()
}

func (l *FileLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.FilePath == "" {
		return 0, errors.New("log filepath is empty")
	}

	// open and register handle
	if l.FileHandle == nil {
		f, err := os.OpenFile(l.FilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return 0, err
		}
		l.FileHandle = f
	}
	n, err := l.FileHandle.Write(p)
	l.lastUsed = time.Now()
	if time.Since(l.lastFlush) > l.timeout {
		l.FileHandle.Sync()
		l.lastFlush = time.Now()
	}

	// close timer
	if l.timer == nil {
		var t *time.Timer
		t = time.AfterFunc(l.timeout, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.timer != t || l.FileHandle == nil {
				return // expired timer
			}
			elapsed := time.Since(l.lastUsed)
			if elapsed < l.timeout {
				t.Reset(l.timeout - elapsed) // update new expire
				return
			}
			l.FileHandle.Close()
			l.FileHandle = nil
			l.timer = nil
		})
		l.timer = t
	}
	return n, err
}

func (l *FileLog) Close() error {
	l.mu.Lock() // close all file handle and timer
	defer l.mu.Unlock()
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.FileHandle == nil {
		return nil
	}
	err := l.FileHandle.Close()
	l.FileHandle = nil
	return err
}

// ===== DirectDB folder database =====
var ERR_NOTINIT error = errors.New("directDB not initialized")
var ERR_INVALIDKEY error = errors.New("directDB invalid key length")
var ERR_NOTEXISTS error = errors.New("directDB query not exists")

type DirectDB struct {
	Base  string
	Layer int

	trimLock sync.RWMutex
	dirLock  [256]sync.Mutex // 256 access point
}

// check initialization and key validity
func (db *DirectDB) valid(key []byte) error {
	if db == nil || db.Base == "" || db.Layer <= 0 {
		return ERR_NOTINIT
	}
	if len(key) < 1 || len(key) > 128 {
		return ERR_INVALIDKEY
	}
	return nil
}

// FNV-1a 32-bit hash lock control
func (db *DirectDB) keyhash(key []byte) *sync.Mutex {
	var h uint32 = 2166136261
	for _, b := range key {
		h ^= uint32(b)
		h *= 16777619
	}
	return &db.dirLock[h&255]
}

// build folder path by key
func (db *DirectDB) dirFor(hexKey string, split int) string {
	parts := make([]string, 0, split+2)
	parts = append(parts, db.Base)
	for i := range split {
		parts = append(parts, hexKey[i*2:i*2+2])
	}
	remain := hexKey[split*2:]
	if len(remain) == 2 {
		remain += "x"
	}
	parts = append(parts, remain)
	return filepath.Join(parts...)
}

// return all possible folder path
func (db *DirectDB) findPath(key []byte, name string) []string {
	hexKey := hex.EncodeToString(key)
	hexName := hex.EncodeToString([]byte(name))
	cur := min(len(key)-1, db.Layer)
	maxSplit := min(len(key)-1, 6) // max layer 6

	paths := make([]string, 0, maxSplit+1)
	p := db.dirFor(hexKey, cur) // with current layer
	if name != "" {
		p = filepath.Join(p, hexName)
	}
	paths = append(paths, p)
	for s := maxSplit; s >= 1; s-- { // with others
		if s == cur {
			continue
		}
		p = db.dirFor(hexKey, s)
		if name != "" {
			p = filepath.Join(p, hexName)
		}
		paths = append(paths, p)
	}
	return paths
}

func (db *DirectDB) Init(basedir string, layer int) error {
	if strings.TrimSpace(basedir) == "" {
		return errors.New("empty basedir")
	}
	base := filepath.Clean(basedir)
	db.trimLock.Lock()
	defer db.trimLock.Unlock()
	if err := os.MkdirAll(base, 0755); err != nil {
		return err
	}
	db.Base = base
	if layer <= 0 {
		db.Layer = 2
	} else if layer > 6 {
		db.Layer = 6
	} else {
		db.Layer = layer
	}
	return nil
}

func (db *DirectDB) Read(key []byte, name string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("name cannot be empty")
	}
	if err := db.valid(key); err != nil {
		return nil, err
	}
	fl := db.keyhash(key)
	db.trimLock.RLock()
	fl.Lock()
	defer db.trimLock.RUnlock()
	defer fl.Unlock()

	for _, p := range db.findPath(key, name) {
		b, err := os.ReadFile(p)
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return nil, ERR_NOTEXISTS
}

func (db *DirectDB) Write(key []byte, name string, data []byte) error {
	if name == "" {
		return errors.New("name cannot be empty")
	}
	if err := db.valid(key); err != nil {
		return err
	}
	fl := db.keyhash(key)
	db.trimLock.RLock()
	fl.Lock()
	defer db.trimLock.RUnlock()
	defer fl.Unlock()

	path := db.findPath(key, name)[0] // first with current layer
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return nil
}

func (db *DirectDB) ReadStr(key []byte, name string) (string, error) {
	b, err := db.Read(key, name)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (db *DirectDB) WriteStr(key []byte, name string, data string) error {
	return db.Write(key, name, []byte(data))
}

func (db *DirectDB) Exists(key []byte, name string) bool {
	if db.valid(key) != nil {
		return false
	}
	fl := db.keyhash(key)
	db.trimLock.RLock()
	fl.Lock()
	defer db.trimLock.RUnlock()
	defer fl.Unlock()

	for _, p := range db.findPath(key, name) {
		info, err := os.Stat(p)
		if err == nil && ((name == "" && info.IsDir()) || (name != "" && !info.IsDir())) {
			return true
		}
	}
	return false
}

func (db *DirectDB) Delete(key []byte, name string) error {
	if err := db.valid(key); err != nil {
		return err
	}
	fl := db.keyhash(key)
	db.trimLock.RLock()
	fl.Lock()
	defer db.trimLock.RUnlock()
	defer fl.Unlock()

	paths := db.findPath(key, name)
	deleted := false
	for _, r := range paths {
		info, err := os.Stat(r)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if info.IsDir() {
			err = os.RemoveAll(r)
		} else {
			err = os.Remove(r)
		}
		if err != nil {
			return err
		}
		deleted = true
	}
	if !deleted {
		return ERR_NOTEXISTS
	}
	return nil
}

func (db *DirectDB) Path(key []byte, name string, ensure bool) (string, error) {
	if err := db.valid(key); err != nil {
		return "", err
	}
	fl := db.keyhash(key)
	db.trimLock.RLock()
	fl.Lock()
	defer db.trimLock.RUnlock()
	defer fl.Unlock()

	if ensure {
		dir := db.findPath(key, "")[0]
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", err
		}
		if name == "" {
			return dir, nil
		}
		return filepath.Join(dir, hex.EncodeToString([]byte(name))), nil
	}

	paths := db.findPath(key, name)
	for _, p := range paths {
		info, err := os.Stat(p)
		if err == nil && ((name == "" && info.IsDir()) || (name != "" && !info.IsDir())) {
			return p, nil
		}
	}
	return paths[0], nil
}

func (db *DirectDB) Trim() error {
	if err := db.valid([]byte("dummy")); err != nil {
		return err
	}
	db.trimLock.Lock()
	defer db.trimLock.Unlock()

	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, r := range entries {
			if r.IsDir() {
				if err := walk(filepath.Join(dir, r.Name())); err != nil {
					return err
				}
			}
		}
		entries, err = os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) == 0 && dir != db.Base {
			return os.Remove(dir)
		}
		return nil
	}
	return walk(db.Base)
}

// ===== Server assist =====
func SaveOffset(path string, offset int64, stream io.Reader) (int64, error) {
	if offset < 0 {
		return 0, errors.New("invalid offset")
	}
	if stream == nil {
		return 0, errors.New("invalid stream")
	}

	// open file to write
	flags := os.O_WRONLY
	if offset == 0 {
		flags |= os.O_CREATE
	}
	out, err := os.OpenFile(path, flags, 0644)
	if err != nil {
		if offset > 0 && errors.Is(err, os.ErrNotExist) {
			return 0, errors.New("file to append not exists")
		}
		return 0, err
	}

	// check filesize and offset
	info, err := out.Stat()
	if err != nil {
		out.Close()
		return 0, err
	}
	if offset > info.Size() {
		out.Close()
		return 0, fmt.Errorf("offset %d exceeds filesize %d", offset, info.Size())
	}

	// change seek offset and copy
	if err := out.Truncate(offset); err != nil {
		out.Close()
		return 0, err
	}
	if _, err := out.Seek(offset, io.SeekStart); err != nil {
		out.Close()
		return 0, err
	}
	written, err := io.Copy(out, stream)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return written, err
}

var ErrRate atomic.Int64 // error in 10s
var onErrRate atomic.Bool

func StartErrRate() {
	if !onErrRate.CompareAndSwap(false, true) {
		return
	}
	ErrRate.Store(0)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if !onErrRate.Load() {
				return
			}
			ErrRate.Store(0)
		}
	}()
}

func StopErrRate() {
	onErrRate.Store(false)
}

func CountErrRate(ep10 int64) bool {
	if ep10 <= 0 {
		ep10 = 2048
	}
	return ErrRate.Load() > ep10
}

var ServeErrMs int = 500

func ServeError(w http.ResponseWriter, err string, code int, dolog bool) {
	if code == 404 && onErrRate.Load() { // count 404 for now
		ErrRate.Add(1)
	}
	time.Sleep(time.Duration(ServeErrMs) * time.Millisecond)
	if dolog {
		log.Printf("[ERROR %d] %s", code, err)
	}
	http.Error(w, err, code)
}

var DirACME string

func ServeACME(w http.ResponseWriter, r *http.Request) {
	// check API validity
	if DirACME == "" {
		ServeError(w, "Not Found", http.StatusNotFound, false)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		ServeError(w, "Method Not Allowed", http.StatusMethodNotAllowed, false)
		return
	}
	token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if !ok {
		ServeError(w, "Not Found", http.StatusNotFound, true)
		return
	}
	if token == "" || token == "." || token == ".." || strings.ContainsAny(token, "/\\") {
		ServeError(w, "Invalid Token", http.StatusBadRequest, true)
		return
	}

	// open in root and serve
	f, err := os.OpenInRoot(DirACME, token)
	if err != nil {
		ServeError(w, "Token Not Found", http.StatusNotFound, true)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		ServeError(w, "Token Not Found", http.StatusNotFound, true)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

func ServeCert(name string, pubpath string, privpath string) {
	// generate ECDSA P-384 private key (upgrade to PQC later)
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Printf("ServeCert keygen failed %v", err)
		return
	}
	if name == "" {
		name = "K-ATUSA Programming Club"
	}

	// set certificate validity
	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	// make certificate template
	template := x509.Certificate{
		SerialNumber: nil,
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{name},
		},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// create self-signed certificate and marshal private key
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		log.Printf("ServeCert create cert failed %v", err)
		return
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		log.Printf("ServeCert key marshal failed %v", err)
		return
	}

	// write certificate and private key
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(pubpath, certPEM, 0644); err != nil {
		log.Printf("ServeCert write public %v", err)
		return
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(privpath, keyPEM, 0600); err != nil {
		log.Printf("ServeCert write private %v", err)
		return
	}
}

var cors_repl *strings.Replacer = strings.NewReplacer("%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/", "%5c", "\\", "%5C", "\\", "%00", "\x00")
var CORS_Flags [4]bool = [4]bool{true, true, false, false} // enabled, blockTraversal, allowCredentials, varyOrigin
var CORS_Opts [5][2]string = [5][2]string{
	{"Access-Control-Allow-Origin", "*"},
	{"Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS"},
	{"Access-Control-Allow-Headers", "*"},
	{"Access-Control-Expose-Headers", "Content-Range, Accept-Ranges, Content-Length"},
	{"Access-Control-Max-Age", ""},
} // Origin, Methods, Headers, Expose, MaxAge

var CSP_Flags [3]bool = [3]bool{true, true, false} // enabled, noSniff, reportOnly
var CSP_Opts [13][2]string = [13][2]string{
	{"default-src", "'self'"},
	{"script-src", "'self' 'wasm-unsafe-eval'"},
	{"style-src", "'self' 'unsafe-inline' https://fonts.googleapis.com"},
	{"font-src", "'self' https://fonts.gstatic.com"},
	{"img-src", "'self' blob: data:"},
	{"media-src", "'self' blob:"},
	{"object-src", "'self' blob:"},
	{"frame-src", "'self' blob:"},
	{"connect-src", "'self' blob:"},
	{"worker-src", "'self' blob:"},
	{"base-uri", "'none'"},
	{"frame-ancestors", "'self'"},
	{"report-uri", ""},
}
var CSP_CDN []string = []string{"https://cdnjs.cloudflare.com", "https://cdn.jsdelivr.net", "https://esm.sh"} // trusted CDNs
var CSP_Overwrite string = ""                                                                                 // CSP policy to overwrite

func HandleCORS(next http.Handler) http.Handler {
	f, opts := CORS_Flags, CORS_Opts
	if !f[0] && !f[1] {
		return next // return directly if not enabled
	}

	// make allowed origin list
	origin := strings.TrimSpace(opts[0][1])
	var allow []string
	if origin != "*" {
		for o := range strings.SplitSeq(origin, ",") {
			if o = strings.TrimSpace(o); o != "" {
				allow = append(allow, o)
			}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// block path traversal
		if f[1] {
			if s := cors_repl.Replace("/" + r.URL.Path + "/" + r.URL.RawPath + "/"); strings.Contains(s, "/./") || strings.Contains(s, "/../") || strings.ContainsAny(s, "\\\x00") {
				http.Error(w, "Directory Traversal Detected", http.StatusBadRequest)
				return
			}
		}
		// no CORS attatch
		if !f[0] {
			next.ServeHTTP(w, r)
			return
		}
		// attatch Vary
		h, matched := w.Header(), ""
		if f[3] {
			h.Add("Vary", "Origin")
		}
		// attatch Origin
		if origin == "*" {
			matched = "*"
		} else if req := r.Header.Get("Origin"); req != "" {
			for _, o := range allow {
				if strings.EqualFold(o, req) {
					matched = req
					break
				}
			}
		} else if len(allow) == 1 {
			matched = allow[0]
		}
		// attatch CORS header
		if matched != "" {
			h.Set(opts[0][0], matched)
			for _, kv := range opts[1:4] {
				if kv[1] != "" {
					h.Set(kv[0], kv[1])
				}
			}
			if f[2] {
				h.Set("Access-Control-Allow-Credentials", "true")
			}
			if r.Method == http.MethodOptions && opts[4][1] != "" {
				h.Set(opts[4][0], opts[4][1])
			}
		}
		// reply OPTIONS
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func HandleCSP(next http.Handler) http.Handler {
	// set CSP header
	f, name, policy := CSP_Flags, "Content-Security-Policy", CSP_Overwrite
	if f[2] {
		name += "-Report-Only"
	}
	// assemble CSP policy
	if !f[0] {
		policy = ""
	} else if policy == "" {
		cdn, parts := strings.Join(strings.Fields(strings.Join(CSP_CDN, " ")), " "), []string{}
		for _, d := range CSP_Opts {
			if d[1] != "" {
				if cdn != "" && d[1] != "'none'" && strings.Contains(" script-src style-src font-src img-src connect-src ", " "+d[0]+" ") {
					d[1] += " " + cdn
				}
				parts = append(parts, d[0]+" "+d[1])
			}
		}
		policy = strings.Join(parts, "; ")
	}
	// no CSP attatch
	if !f[1] && policy == "" {
		return next
	}
	// attatch CSP header
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f[1] {
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		if policy != "" {
			w.Header().Set(name, policy)
		}
		next.ServeHTTP(w, r)
	})
}

var HANDLE_CFG [5]int = [5]int{60, 360, 600, 180, 1 << 20} // headerTO, readTO, writeTO, idleTO, headerLimit

func HandleHTTP(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: time.Duration(HANDLE_CFG[0]) * time.Second,
		ReadTimeout:       time.Duration(HANDLE_CFG[1]) * time.Second,
		WriteTimeout:      time.Duration(HANDLE_CFG[2]) * time.Second,
		IdleTimeout:       time.Duration(HANDLE_CFG[3]) * time.Second,
		MaxHeaderBytes:    HANDLE_CFG[4],
	}
}

func HandleHTTPS(addr string, handler http.Handler, tlscfg *tls.Config) *http.Server {
	if tlscfg == nil {
		tlscfg = new(tls.Config)
	}
	srv := HandleHTTP(addr, handler)
	srv.TLSConfig = tlscfg
	return srv
}
