## TP2

공유 키와 HMAC 기반 메세지 인증 프로토콜

Message authenticator protocol based on shared key and HMAC

#### JavaScript

```js
MAC_SHA3256: number
MAC_SHA3512: number

function MkOrders(orders: string[]): Object

class TP2 {
    constructor(mode: number, key: Uint8Array)
    async Sign(order: number, data: Uint8Array | string): Promise<Uint8Array>
    async Verify(order: number, data: Uint8Array | string, mac: Uint8Array): Promise<boolean>
}
```

#### Golang

```go
MAC_SHA3256 uint8
MAC_SHA3512 uint8

func GetTime(mac []byte) int64
func MkOrders(orders []string) (map[string]uint8, error)

struct TP2 {
    Mode uint8
    Key []byte // masked

    func Init(mode uint8, key []byte) error
    func Sign(order uint8, data []byte) ([]byte, error)
    func Verify(order uint8, data []byte, mac []byte) (bool, error)
}

func RegisterLog(path string, outname string)
func ClearLog()

var ERR_NOTINIT error
var ERR_INVALIDKEY error
var ERR_NOTEXISTS error
struct DirectDB {
    func Init(basedir string, layer int) error
    func Read(key []byte, name string) ([]byte, error)
    func Write(key []byte, name string, data []byte) error
    func ReadStr(key []byte, name string) (string, error)
    func WriteStr(key []byte, name string, data string) error
    func Exists(key []byte, name string) bool
    func Delete(key []byte, name string) error
    func Path(key []byte, name string, ensure bool) (string, error)
    func Trim() error
}

func SaveOffset(path string, offset int64, stream io.Reader) (int64, error)
func StartErrRate()
func StopErrRate()
func CountErrRate(ep10 int64) bool
func ServeError(w http.ResponseWriter, err string, code int, dolog bool)
func ServeACME(w http.ResponseWriter, r *http.Request)
func ServeCert(name string, pubpath string, privpath string)
func HandleCORS(next http.Handler) http.Handler
func HandleCSP(next http.Handler) http.Handler
func HandleHTTP(addr string, handler http.Handler) *http.Server
func HandleHTTPS(addr string, handler http.Handler, tlscfg *tls.Config) *http.Server
```

#### Java

```java
int MAC_SHA3256
int MAC_SHA3512

Map<String, int> MkOrders(String[] orders)

class TP2 {
    TP2(int mode, byte[] key)
    byte[] Sign(int order, byte[] data)
    boolean Verify(int order, byte[] data, byte[] mac)
}
```

#### Protocol

- Use order as int between 1 and 255 (0 can be nop)
- Mac is `[mode 1B][order 1B][random 6B][time 8B][hash][hmac]` format, with `[time%64k 2B][random 6B]` should be unique in all message inside TTL
- HMAC signature signs `[mode][order][random][time][hash]`
- Hash function is determined by mode, and data is first hashed and then processed

#### DirectDB

- In Golang, some server assist functions are also packed
- It is a DB that uses file system directly, with key-value structure
- Use random-like key, and length of key/name should be shorter than 128B
- DB layer determines how many nodes it can handle, about `256^(L+1)`