# Lattice-Based Post-Quantum KEM (Go)

AN implementation of a lattice-based public-key encryption scheme
(Module-LWE and Ring-LWR variants) combined with a Fujisaki-Okamoto (FO)
transform to produce an IND-CCA-secure Key Encapsulation Mechanism (KEM),
built on [Lattigo v5](https://github.com/tuneinsight/lattigo).

Originally developed as a university final-year project (Information
Security), covering NIST security levels.

## Disclaimer

This is **research / educational code**. It has not been independently
audited and should **not** be used to protect real data or deployed in
production systems. In particular:

- Several sampling routines (`sampleGaussian`, `sampleTernary` and their
  coin-stream equivalents) are not verified to be constant-time and may
  leak timing information about secret values.
- Parameter sets (`SecurityParameters128/192/256`) are illustrative and
  have not been validated against the LWE-estimator or similar tooling.
- No third-party security review has been performed.

If you want production-grade post-quantum cryptography, use a vetted,
standardised implementation (e.g. ML-KEM / Kyber via an audited library).
This project exists to demonstrate the underlying constructions clearly,
not to replace them.

## What's inside

- **Module-LWE PKE** and **Ring-LWR PKE**: two IND-CPA-secure public-key
  encryption schemes, sharing a common `PKEScheme` interface.
- **FO transform** (`fo.go`): derandomises encryption via a seeded
  `CoinStream`, and adds re-encryption verification with implicit
  rejection, lifting the PKE to IND-CCA security.
- **KEM** (`kem.go`): the public `KEMKeyGen` / `KEMEncaps` / `KEMDecaps`
  API built on top of the FO transform.
- Known-answer tests, parameter validation tests, boundary condition
  tests, concurrency tests, and worked usage examples (see
  `example_usage_test.go`).

## Requirements

- Go 1.21+ (matches `go.mod`)
- [Lattigo v5](https://github.com/tuneinsight/lattigo) (pulled in automatically via `go.mod`)

## Usage

```go
params := SecurityParameters128()
scheme, _ := NewModuleLWEScheme(params)
fo := NewFOTransform(scheme)
kem := NewKEM(fo)

// Bob generates a keypair and publishes the encapsulation key
ek, dk, _ := kem.KEMKeyGen()

// Alice encapsulates a shared secret against Bob's public key
sharedSecret, kemCT, _ := kem.KEMEncaps(ek)

// Alice sends kemCT to Bob over an insecure channel

// Bob decapsulates using his private key
recoveredSecret := kem.KEMDecaps(ek, dk, kemCT)

// sharedSecret == recoveredSecret
```

See `example_usage_test.go` for a runnable version of this, plus a hybrid
encryption example (KEM + AES-GCM) and a tampered-ciphertext example
demonstrating implicit rejection.



## Running the tests

```bash
go test ./...
go test -v -run TestExample   # runnable usage examples with printed output
go test -bench=.              # benchmarks (KeyGen / Encaps / Decaps / serialisation)
```

## How it works, briefly

1. **PKE layer** (Module-LWE or Ring-LWR): standard Lindner-Peikert-style
   encryption: a public matrix/polynomial `A`, secret `s`, and
   `b = A·s + e` (or `Round(a·s)` for LWR). Messages are encoded one byte
   per ring coefficient.
2. **FO transform**: encryption randomness is derived deterministically
   from the message via `G(m) = SHA-256(0x01 || m)`, fed through a
   SHA-256 counter-mode `CoinStream`. Decryption re-encrypts the
   recovered plaintext and compares ciphertexts in constant time
   (`subtle.ConstantTimeCompare`); a mismatch triggers **implicit
   rejection** — a pseudorandom output indistinguishable from a real
   shared secret — rather than an explicit decryption failure.
3. **KEM**: wraps the above into `KEMKeyGen` / `KEMEncaps` / `KEMDecaps`,
   producing a 32-byte shared secret suitable for use as a symmetric key
   (e.g. with AES-GCM, as shown in the examples).

## License

Apache License 2.0 — see [LICENSE](./LICENSE).

## Citation

If you reference this work academically, please cite it as a final-year
project / independent implementation rather than a peer-reviewed or
standardised scheme.
