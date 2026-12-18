# Secure Data Lab – User Manual

## Run
    pip install flask
    python app.py          # then open http://127.0.0.1:5000
Keep all .py files + index.html in the same folder.

## Text Lab
1. Type text in **Input** (or choose *Hex* format to paste ciphertext).
2. Pick an algorithm, fill **Key** (or press **Generate keys**), then Encrypt / Decrypt / Hash / Sign / Verify.
3. Pick **Pipeline / Chain Builder**: choose a preset or add steps one by one, then **Run Pipeline**.
   Each step gets `{data, meta}` and returns `(output, new meta)`; every stage is shown in the output (tick *Show step-by-step*).
   Examples: `DES encrypt -> SHA1 hash` (Encrypt-then-Hash), `SHA1 hash -> DSS sign`, `DH exchange -> DES encrypt` (DES key derived from the DH secret; leave DES key blank).

## File Lab
- **DES-CBC**: file encrypted with the DES key you type (blank = random key shown to you).
- **Hybrid RSA+DES**: random DES key encrypts the file, RSA encrypts that key; both are bundled in one `.enc` JSON package.
- Integrity: SHA-1 / MD5 / DSS signature is computed on the ciphertext and verified before decryption (wrong key or tampering gives a clear error).
- Decrypt: upload the `.enc` file, give the key (DES key, or RSA private key `n,d`); the original filename is restored. Any file type works (txt, pdf, png, docx).

## Added external algorithm: Vigenère cipher
1. Repeat the key letters under the plaintext letters (skip non-letters).
2. Convert each letter to 0-25 (A=0 ... Z=25).
3. Encrypt: C = (P + K) mod 26. Decrypt: P = (C - K) mod 26.
4. Keep the original case and leave non-letters unchanged. Example: ATTACKATDAWN + LEMON -> LXFOPVEFRNHR.

## DES working steps (des_cipher.py)
Key: 64-bit -> PC-1 (56 bits) -> split C/D -> per round rotate left (1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1) -> PC-2 -> 16 round keys (48 bits).
Data: IP -> 16 Feistel rounds (L,R = R, L xor f(R,K): expand E, xor key, 8 S-boxes, permutation P) -> swap -> FP.
