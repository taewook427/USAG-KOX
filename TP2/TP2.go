// test809b : USAG-KOX TP2
package TP2

import (
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// ===== Custom Logger =====
func RegisterLog(path string, timeout int) {
	loginst.Close()
	loginst.Init(path, timeout)
	log.SetOutput(io.MultiWriter(os.Stdout, &loginst)) // console/file multiout
	//log.SetFlags(log.LstdFlags | log.Lshortfile)
}

func ClearLog() {
	loginst.Close()
}

var loginst FileLog

type FileLog struct {
	FilePath   string
	FileHandle *os.File
	mu         sync.Mutex

	timeout  time.Duration
	lastUsed time.Time
	timer    *time.Timer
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
