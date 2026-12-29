// go test
package KeyStore

import (
	"fmt"
	"testing"
	"time"
)

func print0(err error) {
	if err == nil {
		fmt.Println("ok")
	} else {
		fmt.Println("err:", err)
	}
}

func print1(dat []byte, err error) {
	if err == nil {
		fmt.Println("ok:", dat)
	} else {
		fmt.Println("err:", err)
	}
}

func TestMain(m *testing.M) {
	fmt.Println("testing SECURE_LOW")
	Set(SECURE_LOW, "%test:service%", "%test:user%", []byte("0000000011111111"), print0)
	time.Sleep(1 * time.Second)
	Get("%test:service%", "%test:user%", print1)
	time.Sleep(1 * time.Second)
	print0(Rename("%test:service%", "%test:user%", "newuser"))
	time.Sleep(1 * time.Second)
	print0(Delete("%test:service%", "newuser"))
	time.Sleep(1 * time.Second)

	fmt.Println("testing SECURE_MID")
	Set(SECURE_MID|HMAC_SHA3256|SYM_GCM1, "%test:service%", "%test:user%", []byte("2222222233333333"), print0)
	time.Sleep(30 * time.Second)
	Get("%test:service%", "%test:user%", print1)
	time.Sleep(30 * time.Second)
	print0(Delete("%test:service%", "%test:user%"))
	time.Sleep(30 * time.Second)

	fmt.Println("testing SECURE_HIGH")
	Set(SECURE_HIGH|HMAC_SHA3256|SYM_GCM1, "%test:service%", "%test:user%", []byte("4444444455555555"), print0)
	time.Sleep(30 * time.Second)
	Get("%test:service%", "%test:user%", print1)
	time.Sleep(30 * time.Second)
	print0(Delete("%test:service%", "%test:user%"))
	time.Sleep(30 * time.Second)
}
