package vbacompression

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

const chunkSize = 4096

// DecompressContainer decodes MS-OVBA compressed chunks. All end offsets are exclusive.
func DecompressContainer(data []byte) ([]byte, int, error) {
	if len(data) == 0 || data[0] != 1 {
		return nil, 0, fmt.Errorf("invalid VBA container signature")
	}
	var output []byte
	for pos := 1; pos < len(data); {
		if len(data)-pos < 2 {
			return nil, 0, fmt.Errorf("truncated VBA chunk header")
		}
		header := binary.LittleEndian.Uint16(data[pos:])
		end := pos + 3 + int(header&0xfff)
		if header&0x7000 != 0x3000 || end > len(data) {
			return nil, 0, fmt.Errorf("invalid VBA chunk at %d", pos)
		}
		payload := data[pos+2 : end]
		if header&0x8000 == 0 {
			if len(payload) != chunkSize {
				return nil, 0, fmt.Errorf("invalid raw VBA chunk size")
			}
			output = append(output, payload...)
		} else {
			chunk, err := decodeChunk(payload)
			if err != nil {
				return nil, 0, fmt.Errorf("VBA chunk at %d: %w", pos, err)
			}
			output = append(output, chunk...)
		}
		pos = end
	}
	return output, len(data), nil
}

// Copy offsets refer only to bytes already decoded within this chunk.
func decodeChunk(data []byte) ([]byte, error) {
	chunk := make([]byte, 0, chunkSize)
	for len(data) > 0 {
		flags := data[0]
		data = data[1:]
		for bit := 0; bit < 8 && len(data) > 0; bit++ {
			if len(chunk) >= chunkSize {
				return nil, fmt.Errorf("expanded chunk too large")
			}
			if flags&(1<<bit) == 0 {
				chunk = append(chunk, data[0])
				data = data[1:]
				continue
			}
			if len(data) < 2 || len(chunk) == 0 {
				return nil, fmt.Errorf("invalid copy token")
			}
			token := int(binary.LittleEndian.Uint16(data))
			data = data[2:]
			offsetBits := max(4, bits.Len(uint(len(chunk)-1)))
			lengthBits := 16 - offsetBits
			distance := (token >> lengthBits) + 1
			length := (token & ((1 << lengthBits) - 1)) + 3
			if distance > len(chunk) || length > chunkSize-len(chunk) {
				return nil, fmt.Errorf("copy outside VBA chunk")
			}
			// Overlapping copies can refer to bytes added by this token.
			for range length {
				chunk = append(chunk, chunk[len(chunk)-distance])
			}
		}
	}
	return chunk, nil
}
