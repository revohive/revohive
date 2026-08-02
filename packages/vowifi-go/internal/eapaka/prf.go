package eapaka

import (
	"encoding/binary"
	"math/bits"
)

func fips1862PRF(seed []byte, n int) []byte {
	xkey := make([]byte, 20)
	copy(xkey, seed)
	out := make([]byte, 0, n)
	for len(out) < n {
		x := sha1Block(xkey)
		out = append(out, x[:]...)
		addMod160(xkey, x[:])
		addMod160Byte(xkey, 1)
	}
	return out[:n]
}

func sha1Block(xkey []byte) [20]byte {
	var w [80]uint32
	for i := 0; i < 5; i++ {
		w[i] = binary.BigEndian.Uint32(xkey[i*4 : i*4+4])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}

	h0 := uint32(0x67452301)
	h1 := uint32(0xEFCDAB89)
	h2 := uint32(0x98BADCFE)
	h3 := uint32(0x10325476)
	h4 := uint32(0xC3D2E1F0)

	a, b, c, d, e := h0, h1, h2, h3, h4
	for i := 0; i < 80; i++ {
		var f, k uint32
		switch {
		case i < 20:
			f = (b & c) | (^b & d)
			k = 0x5A827999
		case i < 40:
			f = b ^ c ^ d
			k = 0x6ED9EBA1
		case i < 60:
			f = (b & c) | (b & d) | (c & d)
			k = 0x8F1BBCDC
		default:
			f = b ^ c ^ d
			k = 0xCA62C1D6
		}
		temp := bits.RotateLeft32(a, 5) + f + e + k + w[i]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = temp
	}

	var out [20]byte
	binary.BigEndian.PutUint32(out[0:4], h0+a)
	binary.BigEndian.PutUint32(out[4:8], h1+b)
	binary.BigEndian.PutUint32(out[8:12], h2+c)
	binary.BigEndian.PutUint32(out[12:16], h3+d)
	binary.BigEndian.PutUint32(out[16:20], h4+e)
	return out
}

func addMod160(dst, add []byte) {
	carry := 0
	for i := 19; i >= 0; i-- {
		sum := int(dst[i]) + int(add[i]) + carry
		dst[i] = byte(sum)
		carry = sum >> 8
	}
}

func addMod160Byte(dst []byte, add byte) {
	carry := int(add)
	for i := 19; i >= 0 && carry != 0; i-- {
		sum := int(dst[i]) + carry
		dst[i] = byte(sum)
		carry = sum >> 8
	}
}
