# Nonce Handling & Security Architecture in AES-256-GCM

## 1. Why a Fresh 96-Bit Nonce is Used for Every File

In AES-GCM (Galois/Counter Mode), the **nonce** (Number used ONCE) or Initialization Vector (IV) is a critical parameter that guarantees semantic security:

1. **NIST SP 800-38D Recommendation (96 Bits):**  
   The GCM specification mandates a 96-bit (12-byte) nonce length as optimal. When a 96-bit nonce is provided, AES-GCM appends a 32-bit counter starting at `00000001` to form the initial 128-bit counter block $J_0 = \text{IV} \parallel 0^{31}1$. If nonces of any other length are used, GCM must hash the nonce through the GHASH function over $\text{GF}(2^{128})$, which incurs extra computational latency and introduces potential hash collision risks.
2. **Probabilistic Uniqueness & Ciphertext Diversity:**  
   Generating a fresh 96-bit nonce for each encryption operation guarantees that encrypting the same file or identical plaintext repeatedly under the same master key produces completely different, uncorrelated ciphertexts. This prevents traffic analysis and eliminates equality leakage.

---

## 2. Why Nonce Reuse in AES-GCM is Catastrophic (The "Forbidden Attack")

Reusing a nonce with the same key in AES-GCM compromises **both confidentiality and authenticity**, reducing the cipher's security to zero.

### A. Loss of Confidentiality (Keystream Cancellation)
AES-GCM encrypts plaintext using Counter (CTR) mode:
$$C_i = P_i \oplus \text{AES}_K(\text{Nonce} \parallel i)$$

If the same key $K$ and nonce are reused for two distinct messages $P_1$ and $P_2$, the generated keystream is identical:
$$C_1 \oplus C_2 = (P_1 \oplus \text{Keystream}) \oplus (P_2 \oplus \text{Keystream}) = P_1 \oplus P_2$$

The attacker eliminates the encryption entirely by XORing the two ciphertexts. With known plaintext segments or standard statistical frequency analysis, the underlying plaintext can be recovered.

### B. Loss of Authenticity (The GHASH Forgery Attack)
The catastrophic vulnerability of AES-GCM nonce reuse is the complete recovery of the GHASH authentication key $H = \text{AES}_K(0^{128})$. 

The authentication tag $T$ is computed as:
$$T = \text{GHASH}_H(A, C) \oplus \text{AES}_K(\text{Nonce} \parallel 1)$$

When the same nonce is reused across two messages $(C_1, T_1)$ and $(C_2, T_2)$, the masking term $\text{AES}_K(\text{Nonce} \parallel 1)$ is identical and cancels out:
$$T_1 \oplus T_2 = \text{GHASH}_H(A_1, C_1) \oplus \text{GHASH}_H(A_2, C_2)$$

Since $\text{GHASH}_H$ is an evaluated polynomial over the finite field $\text{GF}(2^{128})$, this equation forms a low-degree polynomial where $H$ is the only unknown root:
$$P(H) = 0$$

An attacker can factor this polynomial over $\text{GF}(2^{128})$ in milliseconds to recover $H$. Once $H$ is known, the attacker can forge valid authentication tags for arbitrary chosen ciphertext messages, entirely breaking the integrity and authenticity of the system.

---

## 3. How This Utility Handles Nonces

The `crypto_tool.py` utility strictly enforces nonce hygiene through the following architectural design:

1. **Kernel-Grade Entropy (CSPRNG):**  
   Nonces are generated dynamically on every encryption using `os.urandom(12)`. This calls the host operating system's cryptographic random source (`BCryptGenRandom` on Windows, `getrandom(2)` / `/dev/urandom` on POSIX systems), preventing predictable sequences or seed collision.
2. **Self-Contained Payload Framing:**  
   The nonce is prepended directly to the output ciphertext payload:
   ```text
   [ 12-byte Nonce ] || [ Encrypted Ciphertext ] || [ 16-byte GCM Authentication Tag ]
   ```
   Because nonces do not need to remain secret (only unique), storing the nonce alongside the ciphertext ensures seamless, self-contained decryption without external state coordination.
3. **No User-Supplied or Static Nonces:**  
   The CLI prohibits manual nonce input or counter reuse. Every invocation of `encrypt` and `hybrid-encrypt` automatically generates a fresh, independent 96-bit nonce.
4. **Fail-Closed Verification:**  
   During decryption, if the nonce, ciphertext, or 16-byte authentication tag is modified by even a single bit, the underlying AEAD engine raises `cryptography.exceptions.InvalidTag`. The utility immediately halts, deletes intermediate state, and exits with code 1.
