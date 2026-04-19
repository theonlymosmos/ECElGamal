# EC-ElGamal in Java

Educational Java implementation of the EC-ElGamal public-key encryption scheme over a finite elliptic curve. The project demonstrates finite-field arithmetic, elliptic-curve point operations, Koblitz-style message embedding, and a complete encrypt/decrypt flow in a single self-contained program.

## Technical Summary

- Finite-field support with positive modulo normalization and modular inversion.
- Curve construction with primality checking, non-singular parameter selection, generator-point discovery, and group-order calculation.
- Elliptic-curve arithmetic through point addition, point doubling, and left-to-right double-and-add scalar multiplication.
- End-to-end EC-ElGamal encryption and decryption using point-encoded messages.

## Implementation Architecture

### 1. Mathematical Foundation

The implementation first builds the arithmetic environment over the finite field `F_p`:

- `mod(...)` keeps all values in the range `0..p-1`, avoiding negative residues from Java's `%` operator.
- `modInverse(...)` computes multiplicative inverses with `BigInteger`, enabling division inside the field.
- `isPrime(p)` validates the field modulus using the `6k +/- 1` primality optimization.
- `chooseAB(p)` selects curve parameters `a` and `b` such that the discriminant `4a^3 + 27b^2 != 0 (mod p)`.
- `choosePrimitivePoint(...)` scans the field to find the first valid point on the curve.
- `calculateOrder(...)` counts all valid points, including the point at infinity, to estimate the group size.

### 2. Cryptographic Engine

All elliptic-curve motion is expressed through point addition:

- `addPoints(P, Q, a, p)` handles both point addition and point doubling.
- For doubling, it uses the tangent slope `s = (3x^2 + a) / (2y) mod p`.
- For addition, it uses the secant slope `s = (y2 - y1) / (x2 - x1) mod p`.
- `doubleAndAdd(k, P, a, p)` performs scalar multiplication in `O(log k)` time by scanning the scalar in binary from left to right.

### 3. Protocol Execution

The EC-ElGamal flow is implemented on top of the curve arithmetic:

- `encodeMessage(...)` maps an integer message to a valid curve point using a Koblitz-style embedding strategy.
- `encrypt(...)` computes `C1 = kG` and `C2 = M + kQ`, where `Q` is the receiver's public key.
- `decrypt(...)` reconstructs the shared secret `dC1`, negates it, and recovers the original message point with `M = C2 - dC1`.
- The demo decodes the message from the recovered point by dividing the embedded `x` value by the encoding factor.

## Build and Run

```powershell
javac ECElGamal.java
"26" | java ECElGamal
```

## Example Output

```text
=== EC-ElGamal Implementation ===
Enter a message number to encrypt (e.g., 26):

[Setup]
Curve: y^2 = x^3 + 1x + 1 mod 1009
Generator Point G: (0, 1)
Order of Curve #E: 1034

[Keys]
Receiver Private Key (d): 42
Receiver Public Key (Q):  (758, 865)

[Encryption]
Ciphertext C1: (664, 166)
Ciphertext C2: (808, 722)

[Decryption]
Recovered Message: 26
```

## Notes

- This is an educational demonstration, not a production-ready cryptographic library.
- The receiver private key and ephemeral encryption key are fixed to keep the sample output reproducible.
- The implementation prioritizes readability and algorithm visibility over hardened security practices.
