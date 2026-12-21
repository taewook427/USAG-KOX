## KeyStore

WebAuthn/Android 패스키 인터페이스, 언어와 운용환경에 따라 패스키 사양이 다릅니다

WebAuthn/Android Passkey Interface, Passkey specifications vary depending on the language and OS

#### javascript

```js
SECURE_MID: number
SECURE_HIGH: number

async function Set(lvl: number, service: string, user: string, secret: Uint8Array|string, create: boolean = true, timeout: number = 120)
async function Get(service: string, user: string, timeout: number = 120): Promise<Uint8Array>
function Delete(service: string, user: string)
function Rename(service: string, old: string, new: string)
```

#### golang

```go
SECURE_LOW int
SECURE_MID int
SECURE_HIGH int

func Set(lvl int, service string, user string, secret []byte, callback func(err error))
func Get(service string, user string, callback func(secret []byte, err error))
func Delete(service string, user string) error
func Rename(service string, old string, new string) error
```

#### java

```java
```

#### Security Levels

- `SECURE_LOW`: Default OS keyring, user notification not required
- `SECURE_MID`: User PRF notified, but verification not required
- `SECURE_HIGH`: User PRF verification required