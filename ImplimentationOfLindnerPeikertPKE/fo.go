// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"math/big"

	"github.com/tuneinsight/lattigo/v5/ring"
)

// ringPoly is used so that fo.go and kem.go can reference

type ringPoly = ring.Poly

// My concept for fo.go, Fujisaki-Okamoto (FO) transformation layer :

// Converts the IND-CPA ModuleLWEScheme into an IND-CCA secure scheme with...
//   1. Derandomisation: encryption coins are derived from the message
//      through a hash function G (modelled as a random oracle).

//   2. Re-encryption verification: decryption re-encrypts the recovered
//      plaintext and compares ciphertexts. mismatches trigger implicit
//      rejection rather than showing the failure.
//
// Hash oracles used:
//   G(m)      = SHA-256(0x01 || m)  -->  32-byte seed for coin expansion
//   H(ct)     = SHA-256(0x02 || serialise(ct))  -->  32-byte shared secret
//   K(sk, ct) = SHA-256(0x03 || serialise(sk) || serialise(ct))  --> 32-byte implicit-rejection key (indistinguishable from H output)
//
// CoinStream: a SHA-256 counter mode stream keyed on the G output seed.
//   CoinStream(seed, i) = SHA-256(seed || BigEndian32(i))
//   Bytes are drawn sequentially to fill ternary vectors and error polys.

const (
	// SharedSecretSize is the length of KEM shared secret - SHA-256 output
	SharedSecretSize = 32

	tagG byte = 0x01 // seed derivation
	tagH byte = 0x02 // shared-secret derivation
	tagK byte = 0x03 // implicit rejection key
)

// CoinStream – deterministic byte stream for derandomised sampling

// CoinStream expands a 32-byte seed into an unlimited stream of bytes using
// SHA-256 in counter mode. It is the single source of randomness for
// DeterministicEncrypt, so that the same seed always produces the same
// ciphertext. The property the FO transform requires.
type CoinStream struct {
	seed    [32]byte
	counter uint32   // current block index
	buf     [32]byte // current SHA-256 output block
	pos     int      // read position within buf
}

// NewCoinStream creates a CoinStream keyed on seed.
func NewCoinStream(seed [32]byte) *CoinStream {
	return &CoinStream{seed: seed, counter: 0, pos: 32} // pos=32 forces first block gen
}

// Read fills p with the next len(p) bytes from the stream.

func (cs *CoinStream) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		if cs.pos >= 32 {
			// Generate next block: SHA-256(seed || counter_BE32)
			h := sha256.New()
			h.Write(cs.seed[:])
			cBytes := [4]byte{
				byte(cs.counter >> 24),
				byte(cs.counter >> 16),
				byte(cs.counter >> 8),
				byte(cs.counter),
			}
			h.Write(cBytes[:])
			copy(cs.buf[:], h.Sum(nil))
			cs.counter++
			cs.pos = 0
		}
		n := copy(p[written:], cs.buf[cs.pos:])
		cs.pos += n
		written += n
	}
	return written, nil
}

// Deterministic sampling helpers (use CoinStream instead of crypto/rand)

// sampleTernaryCoin samples a single ternary coefficient {0, 1, Q-1} from the
// coin stream. Draws one byte and reduce mod 3.  To avoid bias (256 mod 3 = 1)
// we use rejection sampling: discard any byte >= 255

func sampleTernaryCoin(cs *CoinStream, q uint64) uint64 {
	var buf [1]byte
	for {
		cs.Read(buf[:])
		if buf[0] < 255 { // reject only 0xFF to remove mod-3 bias
			switch buf[0] % 3 {
			case 0:
				return 0
			case 1:
				return 1
			default:
				return q - 1 // −1 mod Q
			}
		}
	}
}

// sampleGaussianCoin draws one Gaussian sample using
// Box Muller over the coin stream, returns the sample reduced mod Q.
// Returns two samples. caller uses or discards the second as needed.
func sampleGaussianCoin(cs *CoinStream, sigma float64, q uint64) (uint64, uint64) {
	var buf [16]byte
	cs.Read(buf[:]) // 8 bytes for u1, 8 bytes for u2

	maxF := float64(^uint64(0))
	u1 := float64(new(big.Int).SetBytes(buf[0:8]).Uint64()) / maxF
	u2 := float64(new(big.Int).SetBytes(buf[8:16]).Uint64()) / maxF
	if u1 == 0 {
		u1 = 1e-18
	}
	if u2 == 0 {
		u2 = 1e-18
	}

	z0 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Cos(2.0*math.Pi*u2)
	z1 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Sin(2.0*math.Pi*u2)

	return modQsigned(int64(math.Round(z0)), q),
		modQsigned(int64(math.Round(z1)), q)
}

// modQsigned reduces a signed integer into [0, Q).
func modQsigned(x int64, q uint64) uint64 {
	qq := int64(q)
	r := x % qq
	if r < 0 {
		r += qq
	}
	return uint64(r)
}

// FO Transform – main logic

// FOTransform wraps an IND-CPA PKE scheme and provides the derandomised
// encrypt + re-encryption verification that the FO transform needs.
type FOTransform struct {
	pke PKEScheme // the underlying IND-CPA scheme (ModuleLWEScheme or RingLWRScheme)
}

// NewFOTransform creates an FO transform layer over the given PKE scheme.
func NewFOTransform(pke PKEScheme) *FOTransform {
	return &FOTransform{pke: pke}
}

// GetPKE exposes the underlying PKE scheme (needed by KEM for key generation).
func (fo *FOTransform) GetPKE() PKEScheme {
	return fo.pke
}

// HashG derives the 32-byte coin seed from a plaintext message.

// G(m) = SHA-256(0x01 || m)
func HashG(m []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagG})
	h.Write(m)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashH derives the shared secret from a serialised ciphertext.
//
//	H(ct) = SHA-256(0x02 || serialise(ct))
func HashH(ctBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagH})
	h.Write(ctBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashK derives the implicit-rejection key from the secret key and ciphertext.
// This value is indistinguishable from a real shared secret to any adversary
// that does not hold sk.

// K(sk, ct) = SHA-256(0x03 || serialise(sk) || serialise(ct))
func HashK(skBytes, ctBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagK})
	h.Write(skBytes)
	h.Write(ctBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Serialisation – deterministic byte representations for hashing

// Layout (all multi-byte integers little-endian uint64):
//   Ciphertext: [len(C0) as u32][len(C1) as u32]
//               [for each poly in C0: N coefficients as u64]
//               [for each poly in C1: N coefficients as u64]
//   SecretKey:  [len(S) as u32]
//               [for each poly in S: N coefficients as u64]

// SerializeCiphertext produces a canonical byte encoding of a Ciphertext.
func SerializeCiphertext(ct *Ciphertext) []byte {
	n := ct.Params.N
	// Header: 4 bytes for |C0|, 4 bytes for |C1|
	totalPolys := len(ct.C0) + len(ct.C1)
	buf := make([]byte, 8+totalPolys*n*8)

	// Write poly counts (little-endian u32)
	putU32LE(buf[0:4], uint32(len(ct.C0)))
	putU32LE(buf[4:8], uint32(len(ct.C1)))

	offset := 8
	for _, poly := range ct.C0 {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	for _, poly := range ct.C1 {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	return buf
}

// SerializeSecretKey produces a canonical byte encoding of a SecretKey.
func SerializeSecretKey(sk *SecretKey) []byte {
	n := sk.Params.N
	buf := make([]byte, 4+len(sk.S)*n*8)
	putU32LE(buf[0:4], uint32(len(sk.S)))
	offset := 4
	for _, poly := range sk.S {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	return buf
}

// writePolyCoeffs writes a slice of uint64 coefficients into buf at offset,
// each as 8 little-endian bytes.  Returns the new offset.
func writePolyCoeffs(buf []byte, offset int, coeffs []uint64) int {
	for _, c := range coeffs {
		putU64LE(buf[offset:offset+8], c)
		offset += 8
	}
	return offset
}

func putU32LE(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

func putU64LE(b []byte, v uint64) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
	b[4] = byte(v >> 32)
	b[5] = byte(v >> 40)
	b[6] = byte(v >> 48)
	b[7] = byte(v >> 56)
}

// DeterministicEncrypt – the derandomised encryption needed for FO

// DeterministicEncrypt performs FO-derandomised encryption.  The seed
// argument is G(m). The output ciphertext is fully determined by (pk, seed, msg).

func (fo *FOTransform) DeterministicEncrypt(pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	//ModuleLWE or RingLWR scheme to access the ring.

	switch s := fo.pke.(type) {
	case *ModuleLWEScheme:
		return deterministicEncryptModuleLWE(s, pk, msg, seed)
	case *RingLWRScheme:
		return deterministicEncryptRingLWR(s, pk, msg, seed)
	default:
		// Use the standard (randomised) Encrypt.
		// This still works for correctness but loses the re-encryption property.
		return fo.pke.Encrypt(pk, msg)
	}
}

// deterministicEncryptModuleLWE mirrors ModuleLWEScheme.Encrypt exactly,
// but draws r, e1, e2 from the CoinStream instead of crypto/rand.
func deterministicEncryptModuleLWE(m *ModuleLWEScheme, pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	k := m.params.ModuleRank
	q := m.params.Q
	cs := NewCoinStream(seed)

	// --- sample r (ternary, k polynomials) ---
	r := make([]*ringPoly, k)
	for i := 0; i < k; i++ {
		r[i] = newPoly(m.ring)
		coeffs := r[i].Coeffs[0]
		for j := range coeffs {
			coeffs[j] = sampleTernaryCoin(cs, q)
		}
	}

	// --- sample e1 (Gaussian, k polynomials) ---
	e1 := make([]*ringPoly, k)
	for i := 0; i < k; i++ {
		e1[i] = newPoly(m.ring)
		coeffs := e1[i].Coeffs[0]
		for j := 0; j < len(coeffs); j += 2 {
			z0, z1 := sampleGaussianCoin(cs, m.params.Sigma, q)
			coeffs[j] = z0
			if j+1 < len(coeffs) {
				coeffs[j+1] = z1
			}
		}
	}

	// --- sample e2 (Gaussian, single polynomial) ---
	e2 := newPoly(m.ring)
	{
		coeffs := e2.Coeffs[0]
		for j := 0; j < len(coeffs); j += 2 {
			z0, z1 := sampleGaussianCoin(cs, m.params.Sigma, q)
			coeffs[j] = z0
			if j+1 < len(coeffs) {
				coeffs[j+1] = z1
			}
		}
	}

	// --- encode message ---
	msgPoly := newPoly(m.ring)
	m.encodeMessage(msg, msgPoly)

	// --- c0 = A^T * r + e1 ---
	c0 := make([]*ringPoly, k)
	for i := 0; i < k; i++ {
		c0[i] = newPoly(m.ring)
		accum := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*pk.A[0*k+i], *r[0], *accum)
		for j := 1; j < k; j++ {
			tmp := newPoly(m.ring)
			m.ring.MulCoeffsMontgomery(*pk.A[j*k+i], *r[j], *tmp)
			m.ring.Add(*accum, *tmp, *accum)
		}
		m.ring.Add(*accum, *e1[i], *c0[i])
	}

	// --- c1 = b^T * r + e2 + encode(m) ---
	c1 := make([]*ringPoly, 1)
	c1[0] = newPoly(m.ring)
	accum := newPoly(m.ring)
	m.ring.MulCoeffsMontgomery(*pk.B[0], *r[0], *accum)
	for i := 1; i < k; i++ {
		tmp := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*pk.B[i], *r[i], *tmp)
		m.ring.Add(*accum, *tmp, *accum)
	}
	m.ring.Add(*accum, *e2, *accum)
	m.ring.Add(*accum, *msgPoly, *c1[0])

	return &Ciphertext{C0: c0, C1: c1, Params: m.params}, nil
}

// deterministicEncryptRingLWR mirrors RingLWRScheme.Encrypt with seeded randomness.
func deterministicEncryptRingLWR(r *RingLWRScheme, pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	q := r.params.Q
	cs := NewCoinStream(seed)

	// --- sample r (single ternary polynomial) ---
	rPoly := newPoly(r.ring)
	{
		coeffs := rPoly.Coeffs[0]
		for j := range coeffs {
			coeffs[j] = sampleTernaryCoin(cs, q)
		}
	}

	// --- encode message ---
	msgPoly := newPoly(r.ring)
	r.encodeMessage(msg, msgPoly)

	// --- c0 = Round(a * r) ---
	c0 := make([]*ringPoly, 1)
	c0[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.A[0], *rPoly, *c0[0])
	r.roundPoly(c0[0], r.params.RoundingBits)

	// --- c1 = Round(b * r) + encode(m) ---
	c1 := make([]*ringPoly, 1)
	c1[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.B[0], *rPoly, *c1[0])
	r.roundPoly(c1[0], r.params.RoundingBits)
	r.ring.Add(*c1[0], *msgPoly, *c1[0])

	return &Ciphertext{C0: c0, C1: c1, Params: r.params}, nil
}

// CiphertextEqual – constant-time comparison of two ciphertexts
//
// The FO re-encryption check MUST be constant-time: whether the
// comparison succeeded is exactly the side-channel the implicit-rejection
// mechanism is designed to prevent.

func CiphertextEqual(ct1, ct2 *Ciphertext) bool {
	b1 := SerializeCiphertext(ct1)
	b2 := SerializeCiphertext(ct2)
	return subtle.ConstantTimeCompare(b1, b2) == 1
}
