// test809b : USAG-KOX TP2
package TP2

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
)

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
