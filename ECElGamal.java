import java.math.BigInteger;
import java.util.Scanner;

public class ECElGamal {
    private static final long FIELD_PRIME = 1009L;
    private static final int ENCODING_FACTOR = 10;
    private static final long RECEIVER_PRIVATE_KEY = 42L;
    private static final long DEMO_EPHEMERAL_KEY = 15L;

    // Represents a coordinate point on the elliptic curve.
    static class Point {
        long x, y;
        boolean isInfinity;

        Point() { this.isInfinity = true; } // Neutral element.
        Point(long x, long y) {
            this.x = x;
            this.y = y;
            this.isInfinity = false;
        }

        @Override
        public String toString() {
            return isInfinity ? "Point at Infinity" : "(" + x + ", " + y + ")";
        }
    }

    // Safe modulo operation to handle negative numbers in Java
    static long mod(long val, long p) {
        return ((val % p) + p) % p;
    }

    // Safe modular inverse using BigInteger
    static long modInverse(long val, long p) {
        BigInteger bigVal = BigInteger.valueOf(mod(val, p));
        BigInteger bigP = BigInteger.valueOf(p);
        return bigVal.modInverse(bigP).longValue();
    }

    // 1. Validate user input.
    static long validateInput(String str) {
        try {
            return Long.parseLong(str.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid input: Please enter a valid integer.");
        }
    }

    // 2. Verify that the field size is prime.
    static boolean isPrime(long n) {
        if (n <= 1) return false;
        if (n <= 3) return true;
        if (n % 2 == 0 || n % 3 == 0) return false;
        
        // Check for factors up to the square root of n
        for (long i = 5; i * i <= n; i += 6) {
            if (n % i == 0 || n % (i + 2) == 0) return false;
        }
        return true;
    }

    // 3. Choose (a, b) for y^2 = x^3 + ax + b.
    static long[] chooseAB(long p) {
        for (long a = 1; a < p; a++) {
            for (long b = 1; b < p; b++) {
                // Reject singular curves: 4a^3 + 27b^2 != 0 mod p.
                long determinant = mod(4 * (a * a * a) + 27 * (b * b), p);
                if (determinant != 0) return new long[]{a, b};
            }
        }
        throw new RuntimeException("Could not find valid curve parameters.");
    }

    // 4. Choose a generator candidate on the curve.
    static Point choosePrimitivePoint(long a, long b, long p) {
        for (long x = 0; x < p; x++) {
            long rhs = mod(x * x * x + a * x + b, p);
            for (long y = 0; y < p; y++) {
                if (mod(y * y, p) == rhs) return new Point(x, y);
            }
        }
        return new Point();
    }

    // 5. Count points to compute the group order #E.
    static long calculateOrder(long a, long b, long p) {
        long count = 1; // Include the point at infinity.
        for (long x = 0; x < p; x++) {
            long rhs = mod(x * x * x + a * x + b, p);
            for (long y = 0; y < p; y++) {
                if (mod(y * y, p) == rhs) {
                    count++;
                }
            }
        }
        return count;
    }

    // 6. Point addition and point doubling.
    static Point addPoints(Point P, Point Q, long a, long p) {
        if (P.isInfinity) return Q;
        if (Q.isInfinity) return P;

        // P + (-P) = O
        if (P.x == Q.x && mod(P.y + Q.y, p) == 0) return new Point();

        long s;
        if (P.x == Q.x && P.y == Q.y) {
            // Point doubling.
            if (P.y == 0) return new Point(); 
            long num = mod(3 * P.x * P.x + a, p);
            long den = modInverse(2 * P.y, p);
            s = mod(num * den, p);
        } else {
            // Point addition.
            long num = mod(Q.y - P.y, p);
            long den = modInverse(Q.x - P.x, p);
            s = mod(num * den, p);
        }

        long x3 = mod(s * s - P.x - Q.x, p);
        long y3 = mod(s * (P.x - x3) - P.y, p);

        return new Point(x3, y3);
    }

    // 7. Left-to-right double-and-add scalar multiplication.
    static Point doubleAndAdd(long k, Point P, long a, long p) {
        if (k == 0 || P.isInfinity) return new Point();

        String kBin = Long.toBinaryString(k);
        Point R = P;

        // Skip the most significant bit because R is initialized to P.
        for (int i = 1; i < kBin.length(); i++) {
            R = addPoints(R, R, a, p);
            if (kBin.charAt(i) == '1') {
                R = addPoints(R, P, a, p);
            }
        }
        return R;
    }

    // Koblitz-style encoding from an integer message to a curve point.
    static Point encodeMessage(long m, long a, long b, long p) {
        for (int j = 0; j < ENCODING_FACTOR; j++) {
            long x = mod(m * ENCODING_FACTOR + j, p);
            long rhs = mod(x * x * x + a * x + b, p);
            for (long y = 0; y < p; y++) {
                if (mod(y * y, p) == rhs) return new Point(x, y);
            }
        }
        throw new RuntimeException("Failed to embed message on curve.");
    }

    // 8. Encrypt M as (C1, C2) = (kG, M + kQ).
    static Point[] encrypt(long m, Point G, Point Q, long a, long b, long p) {
        Point M = encodeMessage(m, a, b, p);
        long k = DEMO_EPHEMERAL_KEY; // Fixed for reproducible classroom output.
        
        Point C1 = doubleAndAdd(k, G, a, p);
        Point kQ = doubleAndAdd(k, Q, a, p);
        Point C2 = addPoints(M, kQ, a, p);
        
        return new Point[]{C1, C2};
    }

    // 9. Recover M = C2 - dC1.
    static long decrypt(Point C1, Point C2, long d, long a, long p) {
        Point dC1 = doubleAndAdd(d, C1, a, p);
        
        Point neg_dC1 = new Point(dC1.x, mod(-dC1.y, p));
        Point M = addPoints(C2, neg_dC1, a, p);
        
        return M.x / ENCODING_FACTOR;
    }

    // 10. Run the complete setup, encryption, and decryption flow.
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("=== EC-ElGamal Implementation ===");
        System.out.print("Enter a message number to encrypt (e.g., 26): ");
        String inputStr = scanner.nextLine();

        try {
            long msg = validateInput(inputStr);

            long p = FIELD_PRIME;

            if (!isPrime(p)) throw new RuntimeException("p is not prime!");

            long[] ab = chooseAB(p);
            long a = ab[0], b = ab[1];
            Point G = choosePrimitivePoint(a, b, p);
            
            long order = calculateOrder(a, b, p);

            System.out.println("\n[Setup]");
            System.out.println("Curve: y^2 = x^3 + " + a + "x + " + b + " mod " + p);
            System.out.println("Generator Point G: " + G);
            System.out.println("Order of Curve #E: " + order);

            long d = RECEIVER_PRIVATE_KEY;
            Point Q = doubleAndAdd(d, G, a, p);

            System.out.println("\n[Keys]");
            System.out.println("Receiver Private Key (d): " + d);
            System.out.println("Receiver Public Key (Q):  " + Q);

            Point[] ciphertext = encrypt(msg, G, Q, a, b, p);
            System.out.println("\n[Encryption]");
            System.out.println("Ciphertext C1: " + ciphertext[0]);
            System.out.println("Ciphertext C2: " + ciphertext[1]);

            long decryptedMsg = decrypt(ciphertext[0], ciphertext[1], d, a, p);
            System.out.println("\n[Decryption]");
            System.out.println("Recovered Message: " + decryptedMsg);

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        } finally {
            scanner.close();
        }
    }
}


