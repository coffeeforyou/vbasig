package vbacompression

import (
	"bytes"
	"testing"
)

func TestLargeStreamAndOverlappingCopy(t *testing.T) {
	data := []byte{1}
	for range 17 {
		data = append(data, 0xff, 0x3f)
		data = append(data, make([]byte, 4096)...)
	}
	data = append(data, 3, 0xb0, 2, 'A', 0, 0)
	out, n, err := DecompressContainer(data)
	if err != nil || n != len(data) || len(out) != 17*4096+4 || string(out[len(out)-4:]) != "AAAA" {
		t.Fatal(n, len(out), err)
	}
}

func TestFinalFlagByteIsNotALiteral(t *testing.T) {
	data := append([]byte{1, 9, 0xb0, 0}, []byte("12345678")...)
	data = append(data, 0)
	out, _, err := DecompressContainer(data)
	if err != nil || !bytes.Equal(out, []byte("12345678")) {
		t.Fatal(out, err)
	}
}

func TestRejectMalformedChunks(t *testing.T) {
	for _, data := range [][]byte{nil, {1, 0}, {1, 4, 0xb0, 0}, {1, 1, 0xb0, 1, 0}, {1, 3, 0xb0, 2, 'A', 0, 16}, {1, 3, 0xb0, 2, 'A', 255, 15}} {
		if _, _, err := DecompressContainer(data); err == nil {
			t.Errorf("accepted %x", data)
		}
	}
}

func TestCopyAfter64KiBOfExpandedData(t *testing.T) {
	// Each six-byte chunk expands to 4096 copies of its own literal.
	// Only the output position crosses 64 KiB.
	data := []byte{1}
	var want []byte
	for i := range 17 {
		literal := byte('A' + i)
		data = append(data, 3, 0xb0, 2, literal, 0xfc, 0x0f)
		want = append(want, bytes.Repeat([]byte{literal}, 4096)...)
	}
	got, n, err := DecompressContainer(data)
	if err != nil || n != len(data) || !bytes.Equal(got, want) {
		t.Fatalf("consumed %d bytes, expanded to %d bytes, error %v", n, len(got), err)
	}
}
