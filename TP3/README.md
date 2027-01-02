## TP3

HTTP 네트워크에서 TLS처럼 보안 기능을 추가해주는 프로토콜

Protocol that adds security features like TLS, over HTTP network

#### JavaScript

```js
STAGE_NONE: number
STAGE_STARTED: number
STAGE_M1SENT: number
STAGE_M2SENT: number
STAGE_M3SENT: number
STAGE_ERROR: number

class TP3Client {
    Status: number
    Mode: number
    UID: Uint8Array

    async function HandshakeM1(m1, sign, secret, verify): Promise<Uint8Array>
    async function HandshakeM3(m3)
    async function Encrypt(data): Promise<Uint8Array>
    async function Decrypt(data): Promise<Uint8Array>
}
```

#### Golang

```go
MAC_SHA3256 uint16
MAC_SHA3512 uint16

HASH_SHA3     uint16
HASH_ARG2_LOW uint16
HASH_ARG2_ST  uint16

SYM_GCM1  uint16
SYM_GCMX1 uint16

ASYM_ECC1 uint16
ASYM_PQC1 uint16

STAGE_NONE    int
STAGE_STARTED int
STAGE_M1SENT  int
STAGE_M2SENT  int
STAGE_M3SENT  int
STAGE_ERROR   int

struct TP3Client {
    Status  int
    Mode    uint16
    UID     uint64

    func HandshakeM1(m1 []byte, sign []byte, secret []byte, verify bool) ([]byte, error)
    func HandshakeM3(m3 []byte) error
    func Encrypt(data []byte) ([]byte, error)
    func Decrypt(data []byte) ([]byte, error)
}

struct TP3Server {
    Mode uint16

    func Init(mode uint16, secret []byte) error
    func GC(status bool)
    func NewConn() (uint64, []byte, []byte, error)
    func HandshakeConn(m2 []byte) (uint64, []byte, error)
    func RegisterConn(UID uint64) error
    func Encrypt(UID uint64, data []byte) ([]byte, error)
    func Decrypt(data []byte) (uint64, []byte, error)
}
```

#### Java

```java
int MAC_SHA3256
int MAC_SHA3512

int HASH_SHA3
int HASH_ARG2_LOW
int HASH_ARG2_ST

int SYM_GCM1
int SYM_GCMX1

int ASYM_ECC1
int ASYM_PQC1

int STAGE_NONE
int STAGE_STARTED
int STAGE_M1SENT
int STAGE_M2SENT
int STAGE_M3SENT
int STAGE_ERROR

class TP3Client {
    int Status
    int Mode
    long UID // u64 bit pattern

    byte[] HandshakeM1(byte[] m1, byte[] sign, byte[] secret, boolean verify)
    void HandshakeM3(byte[] m3)
    byte[] Encrypt(byte[] data)
    byte[] Decrypt(byte[] data)
}
```

#### Protocol

- TP3 requires one server handling multiple clients with UID
- Prepare
    - Fixed Length: mode 2B, UID 8B, time 8B (Unix second LE), salt 32B, pre-secret 32B, counter 8B (LE)
    - Server generates svr-pub, svr-priv, salt, auth(`KDF(salt + S)`) for shared secret S when initialized
- Handshake
    - Server generates UID, sends PM1(`mode | UID | time | salt | svr-pub`) to client with hmac signed by auth
    - Client can check validity with shared secret S
    - Client generates cli-pub, cli-priv, cli-ps, sends EM2(`Hash(PM1) | UID | time | cli-ps | cli-pub`) which is encrypted by svr-pub
    - Server generates svr-ps, sends EM3(`Hash(PM1|EM2) | time | svr-ps`) which is encrypted by cli-pub
    - Both gets master-secret `svr-ps | cli-ps`
- Transmit
    - Both Svr2Cli, Cli2Svr gets message counter working independent
    - Hashing `Direction 1B | Type 1B | time | counter | master-secret` generates encryption and hmac signing key
    - Transmission format is `[UID 8B][time 8B][counter 8B][enc][hmac]` (hmac signs to enc)
    - Successful transmit increases counter and decreased counter is not accepted