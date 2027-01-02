// test811b : USAG-KOX TP3
package TP3

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
)

const (
	// Mac Function Mode
	MAC_SHA3256 uint16 = 0x1
	MAC_SHA3512 uint16 = 0x2

	// Hash Function Mode
	HASH_SHA3     uint16 = 0x10
	HASH_ARG2_LOW uint16 = 0x20
	HASH_ARG2_ST  uint16 = 0x30

	// Symmetric Encryption Mode
	SYM_GCM1  uint16 = 0x100
	SYM_GCMX1 uint16 = 0x200

	// Asymmetric Encryption Mode
	ASYM_ECC1 uint16 = 0x1000
	ASYM_PQC1 uint16 = 0x2000

	// Status
	STAGE_NONE    int = 0
	STAGE_STARTED int = 1
	STAGE_M1SENT  int = 2
	STAGE_M2SENT  int = 3
	STAGE_M3SENT  int = 4
	STAGE_ERROR   int = -1
)

var TTL_TP3 int64 = 7200        // 2hrs
var GC_POOL int = 65536         // 64k sessions
var GC_TICK int64 = 600         // 10min
var GC_CUTOFF int64 = 36 * 3600 // 36hrs

// hashmac, pwhash, sym, asym
func getAlgoName(mode uint16) [4]string {
	var out [4]string
	switch mode & 0x000F {
	case MAC_SHA3256:
		out[0] = "sha3256"
	case MAC_SHA3512:
		out[0] = "sha3512"
	}
	switch mode & 0x00F0 {
	case HASH_SHA3:
		out[1] = "sha3"
	case HASH_ARG2_LOW:
		out[1] = "arg2low"
	case HASH_ARG2_ST:
		out[1] = "arg2st"
	}
	switch mode & 0x0F00 {
	case SYM_GCM1:
		out[2] = "gcm1"
	case SYM_GCMX1:
		out[2] = "gcmx1"
	}
	switch mode & 0xF000 {
	case ASYM_ECC1:
		out[3] = "ecc1"
	case ASYM_PQC1:
		out[3] = "pqc1"
	}
	return out
}

// returns hmac sign size
func getAlgoSize(mode uint16) int {
	switch mode & 0x000F {
	case MAC_SHA3256:
		return 32
	case MAC_SHA3512:
		return 64
	}
	return 0
}

type TP3Session struct {
	Svr2Cli   uint64
	Cli2Svr   uint64
	MasterKey []byte // masked
	mask      *Bencrypt.Masker
	lastUsed  int64
	lock      sync.Mutex
}

func (ses *TP3Session) genkey(macm *Bencrypt.MacMaster, dir byte, ts []byte, cnt []byte) ([]byte, []byte, error) {
	// unmask masterkey
	ses.lock.Lock()
	if ses.mask == nil || len(ses.MasterKey) == 0 {
		ses.lock.Unlock()
		return nil, nil, errors.New("session not initialized")
	}
	mkey, err := ses.mask.XOR(ses.MasterKey)
	defer Bencrypt.Clear(mkey)
	ses.lock.Unlock()
	if err != nil {
		return nil, nil, err
	}

	// ready to generate encKey and macKey
	src := make([]byte, 0, 18+len(mkey))
	src = append(src, dir, 'K')
	src = append(src, ts...)
	src = append(src, cnt...)
	src = append(src, mkey...)
	defer Bencrypt.Clear(src)

	encKey, err := macm.Hash(src)
	if err != nil {
		return nil, nil, err
	}
	if len(encKey) > 32 { // cut encKey to 32B
		Bencrypt.Clear(encKey[32:])
		encKey = encKey[:32]
	}

	src[1] = 'S'
	macKey, err := macm.Hash(src)
	if err != nil {
		Bencrypt.Clear(encKey)
		return nil, nil, err
	}
	return encKey, macKey, nil
}

// set master secret of session
func (ses *TP3Session) Init(mkey []byte) error {
	ses.lock.Lock()
	defer ses.lock.Unlock()
	ses.Svr2Cli = 0
	ses.Cli2Svr = 0
	ses.lastUsed = time.Now().Unix()
	ses.mask = Bencrypt.GetMasker(-1)
	var err error
	ses.MasterKey, err = ses.mask.XOR(mkey)
	return err
}

// returns [UID 8B][time 8B][counter 8B][enc][hmac]
func (ses *TP3Session) Encrypt(mode uint16, svr2cli bool, uid uint64, data []byte) ([]byte, error) {
	// init MacMaster, counter
	algos := getAlgoName(mode)
	if algos[0] == "" || algos[2] == "" {
		return nil, errors.New("invalid mode")
	}
	macm := new(Bencrypt.MacMaster)
	if err := macm.Init(algos[0]); err != nil {
		return nil, err
	}
	dir, ctrPtr := byte('C'), &ses.Cli2Svr
	if svr2cli {
		dir, ctrPtr = 'S', &ses.Svr2Cli
	}

	// get timestamp, counter, update lastUsed
	ses.lock.Lock()
	var timestamp [8]byte
	var counter [8]byte
	var err error
	now := time.Now().Unix()
	binary.LittleEndian.PutUint64(timestamp[:], uint64(now))
	if ses.mask == nil || len(ses.MasterKey) == 0 {
		err = errors.New("session not initialized")
	} else {
		*ctrPtr++
		binary.LittleEndian.PutUint64(counter[:], *ctrPtr)
		ses.lastUsed = now
	}
	ses.lock.Unlock()
	if err != nil {
		return nil, err
	}

	// generate encKey and macKey
	encKey, macKey, err := ses.genkey(macm, dir, timestamp[:], counter[:])
	defer Bencrypt.Clear(encKey)
	defer Bencrypt.Clear(macKey)
	if err != nil {
		return nil, err
	}

	// encrypt and sign
	sm := new(Bencrypt.SymMaster)
	if err := sm.Init(algos[2], encKey); err != nil {
		return nil, err
	}
	defer func() { Bencrypt.Clear(sm.Key) }()
	enc, err := sm.EnBin(data)
	if err != nil {
		return nil, err
	}
	mac, err := macm.HMAC(macKey, enc)
	if err != nil {
		return nil, err
	}

	// assemble output
	out := make([]byte, 24+len(enc)+len(mac))
	binary.LittleEndian.PutUint64(out[0:8], uid)
	copy(out[8:16], timestamp[:])
	copy(out[16:24], counter[:])
	copy(out[24:], enc)
	copy(out[24+len(enc):], mac)
	return out, nil
}

// returns plain
func (ses *TP3Session) Decrypt(mode uint16, svr2cli bool, data []byte) ([]byte, error) {
	// init MacMaster, counter
	algos := getAlgoName(mode)
	macSize := getAlgoSize(mode)
	if algos[0] == "" || algos[2] == "" {
		return nil, errors.New("invalid mode")
	}
	if len(data) < 24+28+macSize {
		return nil, errors.New("packet too short")
	}
	macm := new(Bencrypt.MacMaster)
	if err := macm.Init(algos[0]); err != nil {
		return nil, err
	}
	dir, ctrPtr := byte('C'), &ses.Cli2Svr
	if svr2cli {
		dir, ctrPtr = 'S', &ses.Svr2Cli
	}

	// slice packet, check timestamp
	timestamp := data[8:16]
	counter := data[16:24]
	enc := data[24 : len(data)-macSize]
	mac := data[len(data)-macSize:]
	now := time.Now().Unix()
	ts := int64(binary.LittleEndian.Uint64(timestamp))
	if ts < now-TTL_TP3 || ts > now+TTL_TP3 {
		return nil, errors.New("packet timestamp expired")
	}

	// check session and counter
	ctrMsg := binary.LittleEndian.Uint64(counter)
	var err error
	ses.lock.Lock()
	if ses.mask == nil || len(ses.MasterKey) == 0 {
		err = errors.New("session not initialized")
	} else if ctrMsg <= *ctrPtr {
		err = errors.New("packet counter expired")
	}
	ses.lock.Unlock()
	if err != nil {
		return nil, err
	}

	// generate encKey and macKey
	encKey, macKey, err := ses.genkey(macm, dir, timestamp, counter)
	defer Bencrypt.Clear(encKey)
	defer Bencrypt.Clear(macKey)
	if err != nil {
		return nil, err
	}

	// verify and decrypt
	expMac, err := macm.HMAC(macKey, enc)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(mac, expMac) {
		return nil, errors.New("authentication failed")
	}
	sm := new(Bencrypt.SymMaster)
	if err := sm.Init(algos[2], encKey); err != nil {
		return nil, err
	}
	defer func() { Bencrypt.Clear(sm.Key) }()
	plain, err := sm.DeBin(enc)
	if err != nil {
		return nil, err
	}

	// update counter, lastUsed
	ses.lock.Lock()
	defer ses.lock.Unlock()
	if ses.mask == nil || len(ses.MasterKey) == 0 {
		Bencrypt.Clear(plain)
		return nil, errors.New("session not initialized")
	}
	if ctrMsg <= *ctrPtr {
		Bencrypt.Clear(plain)
		return nil, errors.New("packet counter expired")
	}
	*ctrPtr = ctrMsg
	ses.lastUsed = now
	return plain, nil
}

type TP3Client struct {
	Status  int
	Mode    uint16
	UID     uint64
	Session *TP3Session

	cliSecret []byte // masked
	m1        []byte
	m2        []byte
	mask      *Bencrypt.Masker
	macm      *Bencrypt.MacMaster
	hashm     *Bencrypt.HashMaster
	asymm     *Bencrypt.AsymMaster
}

// gets (M1, sign) from server, returns M2
func (cli *TP3Client) HandshakeM1(m1 []byte, sign []byte, secret []byte, verify bool) ([]byte, error) {
	// check stage, register cleanup
	if cli.Status != STAGE_NONE {
		return nil, errors.New("invalid stage")
	}
	cli.Status = STAGE_STARTED
	ok := false
	defer func() {
		if !ok {
			cli.Status = STAGE_ERROR
			Bencrypt.Clear(cli.cliSecret)
			cli.cliSecret = nil
			cli.m1 = nil
			cli.m2 = nil
			cli.mask = nil
			cli.macm = nil
			cli.hashm = nil
			cli.asymm = nil
		}
	}()

	// parse M1: [mode 2B][UID 8B][time 8B][salt 32B][svr-pub]
	if len(m1) <= 50 {
		return nil, errors.New("m1 too short")
	}
	cli.Mode = binary.LittleEndian.Uint16(m1[0:2])
	cli.UID = binary.LittleEndian.Uint64(m1[2:10])
	timestamp := m1[10:18]
	salt := m1[18:50]
	svrPub := m1[50:]

	// check mode
	algos := getAlgoName(cli.Mode)
	macSize := getAlgoSize(cli.Mode)
	if algos[0] == "" || algos[1] == "" || algos[2] == "" || algos[3] == "" {
		return nil, errors.New("invalid mode")
	}

	// check timestamp
	now := time.Now().Unix()
	ts := int64(binary.LittleEndian.Uint64(timestamp))
	if ts < now-TTL_TP3 || ts > now+TTL_TP3 {
		return nil, errors.New("m1 expired")
	}

	// init masters
	cli.mask = Bencrypt.GetMasker(-1)
	cli.macm = new(Bencrypt.MacMaster)
	cli.hashm = new(Bencrypt.HashMaster)
	cli.asymm = new(Bencrypt.AsymMaster)
	if err := cli.macm.Init(algos[0]); err != nil {
		return nil, err
	}
	if err := cli.hashm.Init(algos[1], 0, 0); err != nil {
		return nil, err
	}
	if err := cli.asymm.Init(algos[3]); err != nil {
		return nil, err
	}

	// verify M1 signature with S
	if verify {
		if len(sign) != macSize {
			return nil, errors.New("invalid signature size")
		}
		auth, userKey, err := cli.hashm.KDF(secret, salt)
		defer Bencrypt.Clear(auth)
		Bencrypt.Clear(userKey) // not used
		if err != nil {
			return nil, err
		}
		expSign, err := cli.macm.HMAC(auth, m1)
		if err != nil {
			return nil, err
		}
		if !hmac.Equal(sign, expSign) {
			return nil, errors.New("authentication failed")
		}
	}

	// load server public key, generate client keypair and pre-secret
	svrAsym := new(Bencrypt.AsymMaster)
	if err := svrAsym.Init(algos[3]); err != nil {
		return nil, err
	}
	if err := svrAsym.Loadkey(svrPub, nil); err != nil {
		return nil, err
	}
	cliPub, cliPriv, err := cli.asymm.Genkey()
	defer Bencrypt.Clear(cliPriv)
	if err != nil {
		return nil, err
	}
	temps := Bencrypt.Random(32)
	defer Bencrypt.Clear(temps)
	cli.cliSecret, err = cli.mask.XOR(temps)
	if err != nil {
		return nil, err
	}

	// build M2: [Hash(PM1)][UID 8B][time 8B][cli-ps 32B][cli-pub]
	m1Hash, err := cli.macm.Hash(m1)
	if err != nil {
		return nil, err
	}
	var tsnow [8]byte
	binary.LittleEndian.PutUint64(tsnow[:], uint64(now))
	m2Plain := make([]byte, 0, macSize+48+len(cliPub))
	m2Plain = append(m2Plain, m1Hash...)
	m2Plain = append(m2Plain, m1[2:10]...)
	m2Plain = append(m2Plain, tsnow[:]...)
	m2Plain = append(m2Plain, temps...)
	m2Plain = append(m2Plain, cliPub...)
	defer Bencrypt.Clear(m2Plain)
	em2, err := svrAsym.Encrypt(m2Plain)
	if err != nil {
		return nil, err
	}

	// save handshake status
	cli.m1 = bytes.Clone(m1)
	cli.m2 = bytes.Clone(em2)
	cli.Status = STAGE_M2SENT
	ok = true
	return em2, nil
}

// gets M3 from server, establish session
func (cli *TP3Client) HandshakeM3(m3 []byte) error {
	// check stage and state
	if cli.Status != STAGE_M2SENT {
		return errors.New("invalid stage")
	}
	macSize := getAlgoSize(cli.Mode)
	if macSize == 0 || cli.mask == nil || cli.macm == nil || cli.asymm == nil || len(cli.cliSecret) != 32 || len(cli.m1) == 0 || len(cli.m2) == 0 {
		return errors.New("invalid handshake state")
	}

	// decrypt M3: [Hash(PM1|EM2)][time 8B][svr-ps 32B]
	plain, err := cli.asymm.Decrypt(m3)
	defer Bencrypt.Clear(plain)
	if err != nil {
		return err
	}
	if len(plain) != macSize+40 {
		return errors.New("invalid m3 size")
	}
	m12Hash := plain[:macSize]
	timestamp := plain[macSize : macSize+8]
	svrPs := plain[macSize+8 : macSize+40]

	// check timestamp
	now := time.Now().Unix()
	ts := int64(binary.LittleEndian.Uint64(timestamp))
	if ts < now-TTL_TP3 || ts > now+TTL_TP3 {
		return errors.New("m3 expired")
	}

	// verify Hash(PM1|EM2)
	m12 := make([]byte, 0, len(cli.m1)+len(cli.m2))
	m12 = append(m12, cli.m1...)
	m12 = append(m12, cli.m2...)
	expHash, err := cli.macm.Hash(m12)
	if err != nil {
		return err
	}
	if !hmac.Equal(m12Hash, expHash) {
		return errors.New("authentication failed")
	}

	// build master-secret [svr-ps|cli-ps] and init session
	cliPs, err := cli.mask.XOR(cli.cliSecret)
	defer Bencrypt.Clear(cliPs)
	if err != nil {
		return err
	}
	mkey := make([]byte, 64)
	copy(mkey[0:32], svrPs)
	copy(mkey[32:64], cliPs)
	defer Bencrypt.Clear(mkey)
	ses := new(TP3Session)
	if err := ses.Init(mkey); err != nil {
		return err
	}

	// update status and cleanup handshake data
	cli.Session = ses
	cli.Status = STAGE_M3SENT
	Bencrypt.Clear(cli.cliSecret)
	cli.cliSecret = nil
	cli.m1 = nil
	cli.m2 = nil
	cli.macm = nil
	cli.hashm = nil
	cli.asymm = nil
	return nil
}

// returns encrypted session packet
func (cli *TP3Client) Encrypt(data []byte) ([]byte, error) {
	if cli.Status != STAGE_M3SENT || cli.Session == nil {
		return nil, errors.New("session not established")
	}
	return cli.Session.Encrypt(cli.Mode, false, cli.UID, data)
}

// returns decrypted session packet
func (cli *TP3Client) Decrypt(data []byte) ([]byte, error) {
	if cli.Status != STAGE_M3SENT || cli.Session == nil {
		return nil, errors.New("session not established")
	}
	if len(data) < 8 || binary.LittleEndian.Uint64(data[0:8]) != cli.UID {
		return nil, errors.New("invalid uid")
	}
	return cli.Session.Decrypt(cli.Mode, true, data)
}

type Handshake struct {
	Status int
	Mode   uint16
	UID    uint64

	lock     sync.Mutex
	lastUsed int64
	mkey     []byte // masked
	m1       []byte
	m2       []byte
	mask     *Bencrypt.Masker
	macm     *Bencrypt.MacMaster
}

// initialize handshake, returns (M1, sign)
func (hs *Handshake) Init(mode uint16, uid uint64, svrPub []byte, salt []byte, auth []byte) ([]byte, []byte, error) {
	// check stage, register cleanup
	hs.lock.Lock()
	defer hs.lock.Unlock()
	if hs.Status != STAGE_NONE {
		return nil, nil, errors.New("invalid stage")
	}
	now := time.Now().Unix()
	hs.Status = STAGE_STARTED
	hs.lastUsed = now
	ok := false
	defer func() {
		if !ok {
			hs.Status = STAGE_ERROR
			hs.m1 = nil
			hs.m2 = nil
			hs.macm = nil
		}
	}()

	// validate arguments, init masters
	algos := getAlgoName(mode)
	if algos[0] == "" || algos[1] == "" || algos[2] == "" || algos[3] == "" || len(svrPub) == 0 {
		return nil, nil, errors.New("invalid argument")
	}
	hs.mask = Bencrypt.GetMasker(-1)
	hs.macm = new(Bencrypt.MacMaster)
	if err := hs.macm.Init(algos[0]); err != nil {
		return nil, nil, err
	}

	// build M1: [mode 2B][UID 8B][time 8B][salt 32B][svr-pub]
	var head [18]byte
	binary.LittleEndian.PutUint16(head[0:2], mode)
	binary.LittleEndian.PutUint64(head[2:10], uid)
	binary.LittleEndian.PutUint64(head[10:18], uint64(now))
	m1 := make([]byte, 0, 50+len(svrPub))
	m1 = append(m1, head[:]...)
	m1 = append(m1, salt...)
	m1 = append(m1, svrPub...)

	// sign M1 with auth
	sign, err := hs.macm.HMAC(auth, m1)
	if err != nil {
		return nil, nil, err
	}

	// save handshake status
	hs.Mode = mode
	hs.UID = uid
	hs.m1 = bytes.Clone(m1)
	hs.Status = STAGE_M1SENT
	ok = true
	return m1, sign, nil
}

// gets M2 from client, returns M3
func (hs *Handshake) HandshakeM2(m2 []byte, m2Plain []byte) ([]byte, error) {
	// check stage and state
	hs.lock.Lock()
	defer hs.lock.Unlock()
	if hs.Status != STAGE_M1SENT {
		return nil, errors.New("invalid stage")
	}
	algos := getAlgoName(hs.Mode)
	macSize := getAlgoSize(hs.Mode)
	if algos[0] == "" || algos[3] == "" || macSize == 0 || hs.mask == nil || hs.macm == nil {
		return nil, errors.New("invalid handshake state")
	}

	// parse M2: [Hash(PM1)][UID 8B][time 8B][cli-ps 32B][cli-pub]
	if len(m2Plain) <= macSize+48 {
		return nil, errors.New("invalid m2 size")
	}
	m1Hash := m2Plain[:macSize]
	cliPs := m2Plain[macSize+16 : macSize+48]
	cliPub := m2Plain[macSize+48:]

	// verify UID, timestamp, Hash(PM1)
	if binary.LittleEndian.Uint64(m2Plain[macSize:macSize+8]) != hs.UID {
		return nil, errors.New("invalid uid")
	}
	now := time.Now().Unix()
	ts := int64(binary.LittleEndian.Uint64(m2Plain[macSize+8 : macSize+16]))
	if ts < now-TTL_TP3 || ts > now+TTL_TP3 {
		return nil, errors.New("m2 expired")
	}
	expM1Hash, err := hs.macm.Hash(hs.m1)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(m1Hash, expM1Hash) {
		return nil, errors.New("authentication failed")
	}

	// load client public key, generate server pre-secret
	cliAsym := new(Bencrypt.AsymMaster)
	if err := cliAsym.Init(algos[3]); err != nil {
		return nil, err
	}
	if err := cliAsym.Loadkey(cliPub, nil); err != nil {
		return nil, err
	}
	temps := Bencrypt.Random(32)
	defer Bencrypt.Clear(temps)

	// build M3: [Hash(PM1|EM2)][time 8B][svr-ps 32B]
	m12 := make([]byte, 0, len(hs.m1)+len(m2))
	m12 = append(m12, hs.m1...)
	m12 = append(m12, m2...)
	m12Hash, err := hs.macm.Hash(m12)
	if err != nil {
		return nil, err
	}
	var tsnow [8]byte
	binary.LittleEndian.PutUint64(tsnow[:], uint64(now))
	m3Plain := make([]byte, 0, macSize+40)
	m3Plain = append(m3Plain, m12Hash...)
	m3Plain = append(m3Plain, tsnow[:]...)
	m3Plain = append(m3Plain, temps...)
	defer Bencrypt.Clear(m3Plain)
	em3, err := cliAsym.Encrypt(m3Plain)
	if err != nil {
		return nil, err
	}

	// store masked master-secret [svr-ps|cli-ps]
	mkey := make([]byte, len(temps)+len(cliPs))
	copy(mkey[0:len(temps)], temps)
	copy(mkey[len(temps):], cliPs)
	defer Bencrypt.Clear(mkey)
	hs.mkey, err = hs.mask.XOR(mkey)
	if err != nil {
		return nil, err
	}
	hs.m2 = bytes.Clone(m2)
	hs.lastUsed = now
	hs.Status = STAGE_M3SENT
	return em3, nil
}

// establish session
func (hs *Handshake) Session() (*TP3Session, error) {
	// check stage and state
	hs.lock.Lock()
	defer hs.lock.Unlock()
	if hs.Status != STAGE_M3SENT {
		return nil, errors.New("invalid stage")
	}
	if hs.mask == nil || len(hs.mkey) == 0 {
		return nil, errors.New("invalid handshake state")
	}

	// unmask master-secret and init session
	mkey, err := hs.mask.XOR(hs.mkey)
	defer Bencrypt.Clear(mkey)
	if err != nil {
		return nil, err
	}
	ses := new(TP3Session)
	if err := ses.Init(mkey); err != nil {
		return nil, err
	}

	// cleanup handshake data
	Bencrypt.Clear(hs.mkey)
	hs.mkey = nil
	hs.m1 = nil
	hs.m2 = nil
	hs.macm = nil
	return ses, nil
}

type TP3Server struct {
	Mode       uint16
	Connecting map[uint64]*Handshake
	Active     map[uint64]*TP3Session
	lock       sync.RWMutex
	isGC       atomic.Bool

	salt   []byte
	auth   []byte // masked
	svrPub []byte
	mask   *Bencrypt.Masker
	asymm  *Bencrypt.AsymMaster
}

func (svr *TP3Server) gcSessions() {
	// GC every GC_TICK, cutoff sessions older than GC_CUTOFF
	defer func() {
		if e := recover(); e != nil {
			svr.isGC.Store(false)
		}
	}()
	ticker := time.NewTicker(time.Duration(GC_TICK) * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if !svr.isGC.Load() {
			return
		}
		connOff := time.Now().Unix() - TTL_TP3
		actOff := time.Now().Unix() - GC_CUTOFF

		// cleanup handshake sessions
		svr.lock.Lock()
		for uid, hs := range svr.Connecting {
			hs.lock.Lock()
			expired := hs.lastUsed < connOff
			if expired {
				Bencrypt.Clear(hs.mkey)
				hs.mkey = nil
				hs.m1 = nil
				hs.m2 = nil
				hs.mask = nil
				hs.macm = nil
				hs.Status = STAGE_ERROR
			}
			hs.lock.Unlock()
			if expired {
				delete(svr.Connecting, uid)
			}
		}

		// cleanup active sessions
		for uid, ses := range svr.Active {
			ses.lock.Lock()
			expired := ses.lastUsed < actOff
			if expired {
				Bencrypt.Clear(ses.MasterKey)
				ses.MasterKey = nil
				ses.mask = nil
			}
			ses.lock.Unlock()
			if expired {
				delete(svr.Active, uid)
			}
		}
		svr.lock.Unlock()
	}
}

// initialize server
func (svr *TP3Server) Init(mode uint16, secret []byte) error {
	// validate mode, register GC
	algos := getAlgoName(mode)
	if algos[0] == "" || algos[1] == "" || algos[2] == "" || algos[3] == "" {
		return errors.New("invalid mode")
	}
	ok := false
	svr.lock.Lock()
	defer func() {
		svr.lock.Unlock()
		if ok {
			svr.GC(true)
		}
	}()
	svr.Mode = mode

	// generate salt, auth, server keypair
	svr.mask = Bencrypt.GetMasker(-1)
	svr.salt = Bencrypt.Random(32)
	hashm := new(Bencrypt.HashMaster)
	if err := hashm.Init(algos[1], 0, 0); err != nil {
		return err
	}
	authRaw, userKey, err := hashm.KDF(secret, svr.salt)
	defer Bencrypt.Clear(authRaw)
	Bencrypt.Clear(userKey)
	if err != nil {
		return err
	}
	svr.auth, err = svr.mask.XOR(authRaw)
	if err != nil {
		return err
	}
	svr.asymm = new(Bencrypt.AsymMaster)
	if err := svr.asymm.Init(algos[3]); err != nil {
		return err
	}
	svrPub, svrPriv, err := svr.asymm.Genkey()
	svr.svrPub = svrPub
	defer Bencrypt.Clear(svrPriv)
	if err != nil {
		return err
	}

	// make connection maps
	svr.Connecting = make(map[uint64]*Handshake)
	svr.Active = make(map[uint64]*TP3Session)
	ok = true
	return nil
}

// start/stop GC about handshake and sessions
func (svr *TP3Server) GC(status bool) {
	if status {
		if svr.isGC.CompareAndSwap(false, true) {
			go svr.gcSessions()
		}
		return
	}
	svr.isGC.Store(false)
}

// server get request of new connection (returns client UID, m1, sign)
func (svr *TP3Server) NewConn() (uint64, []byte, []byte, error) {
	// check server state and UID capacity
	svr.lock.Lock()
	defer svr.lock.Unlock()
	if svr.mask == nil || len(svr.auth) == 0 || len(svr.salt) != 32 || len(svr.svrPub) == 0 || svr.Connecting == nil || svr.Active == nil {
		return 0, nil, nil, errors.New("server not initialized")
	}
	if len(svr.Connecting)+len(svr.Active) >= GC_POOL {
		return 0, nil, nil, errors.New("uid space full")
	}

	// pick unused UID
	var uid uint64
	for {
		uid = binary.LittleEndian.Uint64(Bencrypt.Random(8))
		if _, ok := svr.Connecting[uid]; ok {
			continue
		}
		if _, ok := svr.Active[uid]; ok {
			continue
		}
		break
	}

	// unmask auth, init and register handshake
	auth, err := svr.mask.XOR(svr.auth)
	defer Bencrypt.Clear(auth)
	if err != nil {
		return 0, nil, nil, err
	}
	hs := new(Handshake)
	m1, sign, err := hs.Init(svr.Mode, uid, svr.svrPub, svr.salt, auth)
	if err != nil {
		return 0, nil, nil, err
	}
	svr.Connecting[uid] = hs
	return uid, m1, sign, nil
}

// client sends M2, server sends M3 back (returns client UID, m3)
func (svr *TP3Server) HandshakeConn(m2 []byte) (uint64, []byte, error) {
	// check server state
	svr.lock.RLock()
	mode := svr.Mode
	asymm := svr.asymm
	ready := asymm != nil && svr.Connecting != nil
	svr.lock.RUnlock()
	macSize := getAlgoSize(mode)
	if !ready || macSize == 0 {
		return 0, nil, errors.New("server not initialized")
	}

	// decrypt M2 and extract UID
	m2Plain, err := asymm.Decrypt(m2)
	defer Bencrypt.Clear(m2Plain)
	if err != nil {
		return 0, nil, err
	}
	if len(m2Plain) <= macSize+48 {
		return 0, nil, errors.New("invalid m2 size")
	}
	uid := binary.LittleEndian.Uint64(m2Plain[macSize : macSize+8])

	// lookup handshake and process M2
	svr.lock.RLock()
	hs, ok := svr.Connecting[uid]
	svr.lock.RUnlock()
	if !ok {
		return 0, nil, errors.New("handshake not found")
	}
	m3, err := hs.HandshakeM2(m2, m2Plain)
	if err != nil {
		return 0, nil, err
	}
	return uid, m3, nil
}

// M3 transmit success, session established
func (svr *TP3Server) RegisterConn(UID uint64) error {
	// lookup handshake under lock
	svr.lock.Lock()
	defer svr.lock.Unlock()
	if svr.Connecting == nil || svr.Active == nil {
		return errors.New("server not initialized")
	}
	hs, ok := svr.Connecting[UID]
	if !ok {
		return errors.New("handshake not found")
	}

	// establish session and move to Active
	ses, err := hs.Session()
	if err != nil {
		return err
	}
	delete(svr.Connecting, UID)
	svr.Active[UID] = ses
	return nil
}

// encrypts data for certain client UID
func (svr *TP3Server) Encrypt(UID uint64, data []byte) ([]byte, error) {
	svr.lock.RLock()
	mode := svr.Mode
	ready := svr.Active != nil
	ses, ok := svr.Active[UID]
	svr.lock.RUnlock()
	if !ready {
		return nil, errors.New("server not initialized")
	}
	if !ok || ses == nil {
		return nil, errors.New("session not found")
	}
	return ses.Encrypt(mode, true, UID, data)
}

// decrypts data (returns client UID, plain data)
func (svr *TP3Server) Decrypt(data []byte) (uint64, []byte, error) {
	// extract UID and lookup session
	if len(data) < 8 {
		return 0, nil, errors.New("packet too short")
	}
	uid := binary.LittleEndian.Uint64(data[0:8])
	svr.lock.RLock()
	mode := svr.Mode
	ready := svr.Active != nil
	ses, ok := svr.Active[uid]
	svr.lock.RUnlock()

	if !ready {
		return 0, nil, errors.New("server not initialized")
	}
	if !ok || ses == nil {
		return 0, nil, errors.New("session not found")
	}
	plain, err := ses.Decrypt(mode, false, data)
	if err != nil {
		return 0, nil, err
	}
	return uid, plain, nil
}
