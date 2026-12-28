// test817b : FalseCrypt IO
package FalseCrypt

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Bloom Filter to check CID exists
type BloomFilter struct {
	filterSize uint64
	hashCount  uint32
	lock       sync.RWMutex
	data       []byte
}

func (bf *BloomFilter) Init(cidNum uint64, fpRate float64) {
	bf.lock.Lock()
	defer bf.lock.Unlock()

	// get filter size, -(num * ln(fpRate)) / (ln(2)^2)
	if cidNum == 0 {
		cidNum = 1
	}
	if fpRate <= 0 || fpRate >= 1 {
		fpRate = 0.01
	}
	bf.filterSize = uint64(math.Ceil(-float64(cidNum) * math.Log(fpRate) / math.Pow(math.Log(2), 2)))
	if bf.filterSize%8 != 0 {
		bf.filterSize += 8 - (bf.filterSize % 8)
	}

	// get hash count, (filterSize / num) * ln(2)
	bf.hashCount = uint32(math.Round(float64(bf.filterSize) / float64(cidNum) * math.Log(2)))
	if bf.hashCount == 0 {
		bf.hashCount = 1
	}

	bf.data = make([]byte, bf.filterSize/8)
}

func (bf *BloomFilter) Import(data []byte) error {
	if len(data) < 12 {
		return errors.New("data too short")
	}
	bf.lock.Lock()
	defer bf.lock.Unlock()
	bf.filterSize = binary.LittleEndian.Uint64(data[0:8])
	bf.hashCount = binary.LittleEndian.Uint32(data[8:12])
	bf.data = data[12:]
	if bf.filterSize%8 != 0 || len(bf.data) != int(bf.filterSize/8) {
		return errors.New("bloom filter data is corrupted")
	}
	return nil
}

func (bf *BloomFilter) Export() []byte {
	bf.lock.RLock()
	defer bf.lock.RUnlock()
	res := make([]byte, 12+len(bf.data))
	binary.LittleEndian.PutUint64(res[0:8], bf.filterSize)
	binary.LittleEndian.PutUint32(res[8:12], bf.hashCount)
	copy(res[12:], bf.data)
	return res
}

func (bf *BloomFilter) Add(cid []byte) {
	// CID is random 16B
	if len(cid) != 16 {
		return
	}
	g1 := binary.LittleEndian.Uint64(cid[0:8])
	g2 := binary.LittleEndian.Uint64(cid[8:16])
	bf.lock.Lock()
	defer bf.lock.Unlock()

	// bit_pos = (g1 + i * g2) % filter_size
	for i := uint32(0); i < bf.hashCount; i++ {
		idx := (g1 + uint64(i)*g2) % bf.filterSize
		bf.data[idx/8] |= (1 << (idx % 8))
	}
}

func (bf *BloomFilter) Test(cid []byte) bool {
	// CID is random 16B
	if len(cid) != 16 {
		return false
	}
	g1 := binary.LittleEndian.Uint64(cid[0:8])
	g2 := binary.LittleEndian.Uint64(cid[8:16])
	bf.lock.RLock()
	defer bf.lock.RUnlock()

	// bit_pos = (g1 + i * g2) % filter_size
	for i := uint32(0); i < bf.hashCount; i++ {
		idx := (g1 + uint64(i)*g2) % bf.filterSize
		if (bf.data[idx/8] & (1 << (idx % 8))) == 0 {
			return false
		}
	}
	return true // can be false-positive
}

// IO interface
type VirtualIO interface {
	GetAccount(username string, dst io.Writer) error
	SetAccount(username string, src io.Reader, size int64) error

	ReadChunk(cid []byte) ([]byte, error)
	WriteChunk(cid []byte, data []byte) error
	DelChunk(cid []byte) error

	GetLog() (string, error)
	CheckChunk() []byte
	TrimChunk(bloom []byte) error
	TrimEmpty() error
}

// chunk IO metadata
type ChunkMeta struct {
	MainPath string `json:"mainpath"`
	BfSize   uint64 `json:"bfsize"`

	Paths   []string  `json:"paths"`
	Caps    []int64   `json:"caps"`
	Weights []float32 `json:"weights"`

	ReadKey  []byte `json:"rdkey"`
	WriteKey []byte `json:"wrkey"`
}

func (cm *ChunkMeta) Init(jsonStr string) error {
	return json.Unmarshal([]byte(jsonStr), cm)
}

func (cm *ChunkMeta) Save() (string, error) {
	data, err := json.MarshalIndent(cm, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

type ChunkUnit struct {
	Path     string
	PathLock sync.RWMutex // chunk IO lock
	Used     atomic.Int64
	Cap      int64
	Weight   float32
}

func (u *ChunkUnit) Init(path string, cap int64, weight float32) {
	u.Path = path
	u.Cap = cap
	u.Weight = weight
	os.MkdirAll(path, 0755)

	// get used size of folder
	u.PathLock.RLock()
	defer u.PathLock.RUnlock()
	u.Used.Store(0)
	filepath.WalkDir(path, func(path string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			if info, err := e.Info(); err == nil {
				u.Used.Add(info.Size())
			}
		}
		return nil
	})
}

func (u *ChunkUnit) removeChunk(subDir string, fileName string) (bool, error) {
	u.PathLock.Lock()
	defer u.PathLock.Unlock()
	filePath := filepath.Join(u.Path, subDir, fileName)
	info, err := os.Stat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil // not found
		}
		return false, err
	}

	// decrement used
	size := info.Size()
	if err := os.Remove(filePath); err != nil {
		return false, err
	}
	u.Used.Store(max(u.Used.Load()-size, 0))
	return true, nil // success
}

func (u *ChunkUnit) trimUnit(bf *BloomFilter, logErr func(string, string, error)) int64 {
	var deleted int64
	u.PathLock.Lock()
	defer u.PathLock.Unlock()

	filepath.WalkDir(u.Path, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			logErr("ERROR", "CU.trimunit", fmt.Errorf("%s %v", path, err))
			return nil
		}
		if e.IsDir() {
			return nil
		}

		filename := e.Name()
		if len(filename) == 26 {
			// get CID from filename
			d3 := filepath.Base(filepath.Dir(path))
			d2 := filepath.Base(filepath.Dir(filepath.Dir(path)))
			d1 := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path))))
			if len(d1) == 2 && len(d2) == 2 && len(d3) == 2 {
				hexStr := d1 + d2 + d3 + filename
				cid, err := hex.DecodeString(hexStr)
				if err == nil && len(cid) == 16 {
					if !bf.Test(cid) {
						// get file size
						info, errI := e.Info()
						var size int64
						if errI == nil {
							size = info.Size()
						}

						if errDel := os.Remove(path); errDel == nil {
							deleted++
							u.Used.Store(max(u.Used.Load()-size, 0)) // decrement used
						} else {
							logErr("ERROR", "CU.trimunit", fmt.Errorf("%s %v", path, errDel))
						}
					}
				}
			}
		}
		return nil
	})
	return deleted
}

func (u *ChunkUnit) trimEmpty() (int, error) {
	var count int
	var walk func(string) error
	u.PathLock.Lock()
	defer u.PathLock.Unlock()

	walk = func(path string) error {
		// check if path is a directory
		st, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return nil
		}

		// walk for all subfolders
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := walk(filepath.Join(path, e.Name())); err != nil {
				return err
			}
		}

		// check if folder is empty
		entries, err = os.ReadDir(path)
		if err != nil {
			return err
		}
		if len(entries) == 0 && path != u.Path {
			if err := os.Remove(path); err != nil {
				return err
			}
			count++
		}
		return nil
	}
	err := walk(u.Path)
	return count, err
}

type ChunkBalancer struct {
	MainPath string
	Units    []ChunkUnit

	opReady atomic.Bool // operation ready
	bfReady atomic.Bool // trimming ready
	bf      BloomFilter

	mainLock sync.RWMutex // main area lock
	logLock  sync.Mutex
	logMem   []string
}

func (cb *ChunkBalancer) Init(meta *ChunkMeta) {
	defer func() { // can run in goroutine
		if r := recover(); r != nil {
			cb.Log("PANIC", "CB.Init", fmt.Errorf("%v", r))
		}
	}()
	cb.opReady.Store(false)
	cb.bfReady.Store(false)

	// init main and units
	cb.MainPath = meta.MainPath
	cb.Units = make([]ChunkUnit, len(meta.Paths))
	for i := range meta.Paths {
		var cp int64 = 0
		var wt float32 = 1.0
		if i < len(meta.Caps) {
			cp = meta.Caps[i]
		}
		if i < len(meta.Weights) {
			wt = meta.Weights[i]
		}
		cb.Units[i].Init(meta.Paths[i], cp, wt)
	}
	os.MkdirAll(cb.MainPath, 0755)

	// get bloom filter capacity
	fpRate := 0.001
	ln2Sq := math.Pow(math.Log(2), 2)
	cidNum := max(uint64(math.Round(float64(8*meta.BfSize)*ln2Sq/(-math.Log(fpRate)))), 1)
	cb.bf.Init(cidNum, fpRate)
	cb.Log("INFO", "CB.Init", errors.New("units loaded successfully"))
	cb.opReady.Store(true) // can operate now

	// load all CIDs into bloom filter
	for i := range cb.Units {
		cb.Units[i].PathLock.RLock()
		err := filepath.WalkDir(cb.Units[i].Path, func(path string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				return nil
			}

			filename := e.Name()
			if len(filename) == 26 {
				d3 := filepath.Base(filepath.Dir(path))
				d2 := filepath.Base(filepath.Dir(filepath.Dir(path)))
				d1 := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path))))
				if len(d1) == 2 && len(d2) == 2 && len(d3) == 2 {
					hexStr := d1 + d2 + d3 + filename
					cid, err := hex.DecodeString(hexStr)
					if err == nil && len(cid) == 16 {
						cb.bf.Add(cid)
					}
				}
			}
			return nil
		})

		cb.Units[i].PathLock.RUnlock()
		if err != nil {
			cb.Log("ERROR", "CB.Init", err)
			return // halt if BloomFilter init fails
		}
	}
	cb.Log("INFO", "CB.Init", errors.New("bloomfilter loaded successfully"))
	cb.bfReady.Store(true)
}

func (cb *ChunkBalancer) GetAccount(username string, dst io.Writer) error {
	if !cb.opReady.Load() {
		err := errors.New("operation not ready")
		cb.Log("INFO", "CB.GetAccount", err)
		return err
	}
	cb.mainLock.RLock()
	defer cb.mainLock.RUnlock()

	srcPath := filepath.Join(cb.MainPath, hex.EncodeToString([]byte(username))+".webp")
	file, err := os.Open(srcPath)
	if err != nil {
		cb.Log("ERROR", "CB.GetAccount", err)
		return err
	}
	defer file.Close()
	_, err = io.Copy(dst, file)
	if err != nil {
		cb.Log("ERROR", "CB.GetAccount", err)
	}
	return err
}

func (cb *ChunkBalancer) SetAccount(username string, src io.Reader, size int64) error {
	if !cb.opReady.Load() {
		err := errors.New("operation not ready")
		cb.Log("INFO", "CB.SetAccount", err)
		return err
	}
	cb.mainLock.Lock()
	defer cb.mainLock.Unlock()

	dstPath := filepath.Join(cb.MainPath, hex.EncodeToString([]byte(username))+".webp")
	file, err := os.OpenFile(dstPath+".temp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		cb.Log("ERROR", "CB.SetAccount", err)
		return err
	}

	_, err = io.Copy(file, io.LimitReader(src, size))
	file.Close()
	if err == nil {
		err = os.Rename(dstPath+".temp", dstPath)
	} else {
		os.Remove(dstPath + ".temp")
	}
	cb.Log("ERROR", "CB.SetAccount", err)
	return err
}

func (cb *ChunkBalancer) ReadChunk(cid []byte) ([]byte, error) {
	if !cb.opReady.Load() {
		err := errors.New("operation not ready")
		cb.Log("INFO", "CB.ReadChunk", err)
		return nil, err
	}
	h := hex.EncodeToString(cid)
	subDir := filepath.Join(h[0:2], h[2:4], h[4:6])
	fileName := h[6:]

	// search by order
	for _, idx := range cb.getUnitsOrd(cid) {
		filePath := filepath.Join(cb.Units[idx].Path, subDir, fileName)
		cb.Units[idx].PathLock.RLock()
		data, err := os.ReadFile(filePath)
		cb.Units[idx].PathLock.RUnlock()
		if err == nil {
			return data, nil
		}
	}

	// not found
	err := fmt.Errorf("chunk %x not found", cid)
	cb.Log("INFO", "CB.ReadChunk", err)
	return nil, err
}

func (cb *ChunkBalancer) WriteChunk(cid []byte, data []byte) error {
	if !cb.opReady.Load() {
		err := errors.New("operation not ready")
		cb.Log("INFO", "CB.WriteChunk", err)
		return err
	}

	// remove existing chunk, get size and name
	cb.removeChunk(cid)
	ord := cb.getUnitsOrd(cid)
	size := int64(len(data))
	h := hex.EncodeToString(cid)
	subDir := filepath.Join(h[0:2], h[2:4], h[4:6])
	newFileName := h[6:]

	// check capacity left by order
	for _, idx := range ord {
		cb.Units[idx].PathLock.Lock()
		if cb.Units[idx].Used.Load()+size > cb.Units[idx].Cap {
			cb.Units[idx].PathLock.Unlock()
			continue
		}
		cb.Units[idx].Used.Add(size)

		// write file
		targetDir := filepath.Join(cb.Units[idx].Path, subDir)
		os.MkdirAll(targetDir, 0755)
		err := os.WriteFile(filepath.Join(targetDir, newFileName), data, 0644)
		cb.Units[idx].PathLock.Unlock()
		if err == nil {
			cb.bf.Add(cid)
			return nil
		}
		cb.Log("ERROR", "CB.WriteChunk", err)
	}
	err := fmt.Errorf("all storage full (%x)", cid)
	cb.Log("ERROR", "CB.WriteChunk", err)
	return err
}

func (cb *ChunkBalancer) DelChunk(cid []byte) error {
	if !cb.opReady.Load() {
		err := errors.New("operation not ready")
		cb.Log("INFO", "CB.DelChunk", err)
		return err
	}

	err := cb.removeChunk(cid)
	if err != nil {
		cb.Log("ERROR", "CB.DelChunk", err)
	}
	return err
}

func (cb *ChunkBalancer) CheckChunk() []byte {
	if !cb.bfReady.Load() {
		err := errors.New("bloomfilter not ready")
		cb.Log("INFO", "CB.CheckChunk", err)
		return nil
	}
	return cb.bf.Export()
}

func (cb *ChunkBalancer) TrimChunk(bloom []byte) error {
	if !cb.bfReady.CompareAndSwap(true, false) {
		err := errors.New("trimming in progress")
		cb.Log("INFO", "CB.TrimChunk", err)
		return err
	}

	// load bloom filter
	bf := new(BloomFilter)
	if err := bf.Import(bloom); err != nil {
		cb.Log("ERROR", "CB.TrimChunk", err)
		cb.bfReady.Store(true)
		return err
	}

	go func() {
		defer cb.bfReady.Store(true)
		var wg sync.WaitGroup
		var total atomic.Int64

		// trim for each unit
		for i := range cb.Units {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						cb.Log("PANIC", "CB.TrimChunk", fmt.Errorf("%v", r))
					}
				}()
				total.Add(cb.Units[idx].trimUnit(bf, cb.Log))
			}(i)
		}
		wg.Wait()
		cb.Log("INFO", "CB.TrimChunk", fmt.Errorf("Deleted %d chunks", total.Load()))
	}()
	return nil
}

func (cb *ChunkBalancer) TrimEmpty() error {
	if !cb.bfReady.CompareAndSwap(true, false) {
		err := errors.New("trimming in progress")
		cb.Log("INFO", "CB.TrimEmpty", err)
		return err
	}

	go func() {
		defer cb.bfReady.Store(true)
		var wg sync.WaitGroup
		var total atomic.Int64

		for i := range cb.Units {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						cb.Log("PANIC", "CB.TrimEmpty", fmt.Errorf("%v", r))
					}
				}()
				count, terr := cb.Units[idx].trimEmpty()
				total.Add(int64(count))
				if terr != nil {
					cb.Log("ERROR", "CB.TrimEmpty", terr)
				}
			}(i)
		}
		wg.Wait()
		cb.Log("INFO", "CB.TrimEmpty", fmt.Errorf("Deleted %d empty dirs", total.Load()))
	}()
	return nil
}

func (cb *ChunkBalancer) Log(lvl string, op string, err error) {
	if err == nil {
		return
	}
	if lvl == "" {
		lvl = "INFO"
	}
	if op == "" {
		op = "nop"
	}

	logStr := fmt.Sprintf("[%s] %s: %v", lvl, op, err)
	log.Println(logStr)
	cb.logLock.Lock()
	if cb.logMem == nil {
		cb.logMem = make([]string, 0, 128)
	}
	cb.logMem = append(cb.logMem, time.Now().Format("2006-01-02 15:04:05 ")+logStr)
	if len(cb.logMem) > 512 {
		cb.logMem = cb.logMem[len(cb.logMem)-512:]
	}
	cb.logLock.Unlock()
}

func (cb *ChunkBalancer) GetLog() (string, error) {
	cb.logLock.Lock()
	defer cb.logLock.Unlock()
	if len(cb.logMem) == 0 {
		return "", nil
	}
	res := strings.Join(cb.logMem, "\n")
	cb.logMem = nil
	return res, nil
}

func (cb *ChunkBalancer) getUnitsOrd(cid []byte) []int {
	n := len(cb.Units)
	res := make([]int, n)
	scores := make([]float64, n)

	// CID is 16B random
	g1 := binary.LittleEndian.Uint64(cid[0:8])
	g2 := binary.LittleEndian.Uint64(cid[8:16])

	for i := range n {
		res[i] = i

		// SplitMix64
		mix := g1 ^ g2 ^ uint64(i)
		mix ^= mix >> 30
		mix *= 0xbf58476d1ce4e5b9
		mix ^= mix >> 27
		mix *= 0x94d049bb133111eb
		mix ^= mix >> 31

		// 0.0 ~ 1.0 Normalization
		norm := float64(mix) / float64(^uint64(0))
		scores[i] = norm * float64(cb.Units[i].Cap) * float64(cb.Units[i].Weight)
	}

	// sort by score
	sort.Slice(res, func(i, j int) bool {
		return scores[res[i]] > scores[res[j]]
	})
	return res
}

func (cb *ChunkBalancer) removeChunk(cid []byte) error {
	h := hex.EncodeToString(cid)
	subDir := filepath.Join(h[0:2], h[2:4], h[4:6])
	fileName := h[6:]

	// search by order
	for _, idx := range cb.getUnitsOrd(cid) {
		found, err := cb.Units[idx].removeChunk(subDir, fileName)
		if err != nil {
			return err
		}
		if found {
			return nil
		}
	}
	return fmt.Errorf("chunk %x not found", cid)
}
