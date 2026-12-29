// go test
package TP2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func TestTP2(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	modes := []uint8{MAC_SHA3256, MAC_SHA3512}
	small := []byte("hello TP2")
	large := bytes.Repeat([]byte("A"), 4*1024*1024)

	om, err := MkOrders([]string{"SELECT", "UPDATE", "DELETE"})
	if err != nil {
		t.Fatalf("%v", err)
	}
	for i, r := range om {
		fmt.Printf("%s: %d\n", i, r)
	}

	for _, m := range modes {
		fmt.Printf("Test mode: %x\n", m)
		var tp TP2
		if err := tp.Init(m, key); err != nil {
			t.Fatalf("%v", err)
		}

		// Success 0: length 0 (with time check)
		before := time.Now().Unix()
		mac0, err := tp.Sign(0, nil)
		after := time.Now().Unix()
		if err != nil {
			t.Fatalf("%v", err)
		}
		if ts := GetTime(mac0); ts < before || ts > after {
			t.Fatalf("GetTime %d not in [%d, %d]", ts, before, after)
		}
		ok, err := tp.Verify(0, []byte{}, mac0)
		if err != nil {
			t.Fatalf("%v", err)
		}
		fmt.Println(ok)

		// Success 1: length < 32
		mac1, err := tp.Sign(0, small)
		if err != nil {
			t.Fatalf("%v", err)
		}
		ok, err = tp.Verify(0, small, mac1)
		if err != nil {
			t.Fatalf("%v", err)
		}
		fmt.Println(ok)

		// Success 2: large payload
		mac2, err := tp.Sign(0, large)
		if err != nil {
			t.Fatalf("%v", err)
		}
		ok, err = tp.Verify(0, large, mac2)
		if err != nil {
			t.Fatalf("%v", err)
		}
		fmt.Println(ok)

		// Fail 0: TTL expired
		mac3, err := tp.Sign(0, small)
		if err != nil {
			t.Fatalf("%v", err)
		}
		temp := bytes.Clone(mac3)
		binary.LittleEndian.PutUint64(temp[8:16], uint64(time.Now().Unix()-TTL_TP2-1))
		ok, err = tp.Verify(0, small, temp)
		if ok {
			t.Fatalf("expected fail %v", err)
		} else {
			fmt.Printf("good fail (%v)\n", err)
		}

		// Fail 1: corrupted MAC
		temp = bytes.Clone(mac3)
		temp[len(temp)-1] ^= 0x01
		ok, err = tp.Verify(0, small, temp)
		if ok {
			t.Fatalf("expected fail %v", err)
		} else {
			fmt.Printf("good fail (%v)\n", err)
		}

		// Fail 2: corrupted data
		ok, err = tp.Verify(0, []byte("hello_TP2"), mac3)
		if ok {
			t.Fatalf("expected fail %v", err)
		} else {
			fmt.Printf("good fail (%v)\n", err)
		}

		// Fail 3: replay nonce
		ok, err = tp.Verify(0, small, mac1)
		if ok {
			t.Fatalf("expected fail %v", err)
		} else {
			fmt.Printf("good fail (%v)\n", err)
		}
	}
}
