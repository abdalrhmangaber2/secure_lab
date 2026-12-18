"""Secure Data Lab - run:  python app.py  then open http://127.0.0.1:5000"""
import base64, importlib, json, re, secrets
from flask import Flask, request, jsonify, send_file

import s_DES, RSA, MD5, Dss, des_cipher
from sha1 import sha1

DH = importlib.import_module("Diffie-Hellman")
app = Flask(__name__)
STATE = {}                                    # generated keys live here


# ---------------- key helpers ----------------
def rsa_gen(p=None, q=None):
    p = p or RSA.random_prime(16)
    q = q or RSA.random_prime(16)
    while q == p:
        q = RSA.random_prime(16)
    phi = (p - 1) * (q - 1)
    pub, priv = RSA.generate_keys(p, q, 65537 if phi > 65537 else 3)
    STATE["rsa"] = (pub, priv)
    return {"p": p, "q": q, "n": pub[0], "phi": phi, "e": pub[1], "d": priv[1]}


def get_rsa():
    if "rsa" not in STATE:
        rsa_gen()
    return STATE["rsa"]


def get_dss():
    if "dss" not in STATE:
        params = Dss.generate_global_params()
        x, y = Dss.generate_keys(params)
        STATE["dss"] = (params, x, y)
    return STATE["dss"]


def dkey(k):
    if re.fullmatch(r"[0-9a-fA-F]{16}", k):
        return bytes.fromhex(k)
    return k.encode()[:8].ljust(8, b"\0")


def rsa_enc(data, pub):
    if pub[0] <= 255:
        raise ValueError("RSA modulus n must be > 255 (choose bigger p, q)")
    return " ".join(str(RSA.encrypt_number(b, pub)) for b in data)


def rsa_dec(text, priv):
    try:
        return bytes(RSA.decrypt_number(int(c), priv) for c in text.split())
    except ValueError:
        raise ValueError("RSA decryption failed - wrong private key or bad input")


# ---------------- unified module interface ----------------
class Step:
    """Every algorithm: run(payload, action, key) -> (output_bytes, new_metadata).
    payload = {"data": bytes, "meta": dict} is passed along the pipeline."""
    actions = ()

    def run(self, p, action, key):
        raise NotImplementedError


class SDES(Step):
    actions = ("encrypt", "decrypt")

    def run(self, p, a, key):
        key = key or p["meta"].get("sdes_key", "")
        if not re.fullmatch("[01]{10}", key):
            raise ValueError("S-DES key must be exactly 10 bits (0/1)")
        fn = s_DES.encrypt_bits if a == "encrypt" else s_DES.decrypt_bits
        return bytes(int(fn(format(b, "08b"), key), 2) for b in p["data"]), {}


class DES(Step):
    actions = ("encrypt", "decrypt")

    def run(self, p, a, key):
        key = key or p["meta"].get("des_key")
        if not key:
            raise ValueError("DES key required (or put a DH step before it)")
        f = des_cipher.encrypt if a == "encrypt" else des_cipher.decrypt
        return f(p["data"], dkey(key), p["meta"].get("des_mode", "ECB")), {}


class RSAStep(Step):
    actions = ("encrypt", "decrypt")

    def run(self, p, a, key):
        if key:
            rsa_gen(*[int(v) for v in key.split(",")])
        pub, priv = get_rsa()
        if a == "encrypt":
            return rsa_enc(p["data"], pub).encode(), {"rsa_public": f"n={pub[0]}, e={pub[1]}"}
        return rsa_dec(p["data"].decode(), priv), {}


class DHStep(Step):
    actions = ("exchange",)

    def run(self, p, a, key):
        P, G, x, y = [int(v) for v in (key or "23,9,4,3").split(",")]
        X, Y = DH.generate_public_key(x, P, G), DH.generate_public_key(y, P, G)
        ka, kb = DH.compute_shared_secret(Y, x, P), DH.compute_shared_secret(X, y, P)
        if ka != kb:
            raise ValueError("DH secrets do not match")
        return p["data"], {"dh": f"X={X}, Y={Y}, shared secret={ka}",
                           "des_key": DH.secret_to_des_key(ka), "sdes_key": DH.secret_to_sdes_key(ka)}


class Hash(Step):
    actions = ("hash", "verify")

    def __init__(self, fn):
        self.fn = fn

    def run(self, p, a, key):
        d = self.fn(p["data"])

        if a == "hash":
            return d.encode("ascii"), {"digest": d}

        return p["data"], {
            "digest": d,
            "verified": str(
                d == (key or p["meta"].get("digest", "")).lower()
            )
        }

class DSS(Step):
    actions = ("sign", "verify")

    def run(self, p, a, key):
        params, x, y = get_dss()
        if a == "sign":
            r, s = Dss.sign(p["data"], x, params)
            return p["data"], {"signature": f"{r},{s}"}
        sig = key or p["meta"].get("signature")
        if not sig:
            raise ValueError("Signature 'r,s' required (sign first or paste it in the key box)")
        r, s = [int(v) for v in sig.split(",")]
        return p["data"], {"verified": str(Dss.verify(p["data"], (r, s), y, params))}


class Vigenere(Step):                         # external algorithm
    actions = ("encrypt", "decrypt")

    def run(self, p, a, key):
        if not (key.isascii() and key.isalpha()):
            raise ValueError("Vigenere key must be letters only")
        sign, i, out = (1 if a == "encrypt" else -1), 0, []
        for ch in p["data"].decode():
            if ch.isascii() and ch.isalpha():
                base = 65 if ch.isupper() else 97
                out.append(chr((ord(ch) - base + sign * (ord(key[i % len(key)].lower()) - 97)) % 26 + base))
                i += 1
            else:
                out.append(ch)
        return "".join(out).encode(), {}


ALGS = {"SDES": SDES(), "DES": DES(), "RSA": RSAStep(), "DH": DHStep(), "MD5": Hash(MD5.md5),
        "SHA1": Hash(sha1), "DSS": DSS(), "Vigenere": Vigenere()}


def show(b):
    try:
        t = b.decode()
    except UnicodeDecodeError:
        return None
    return t if all(c.isprintable() or c in "\r\n\t" for c in t) else None


def err(ex):
    return jsonify(ok=False, error=str(ex) or type(ex).__name__), 400


# ---------------- routes ----------------
@app.get("/")
def index():
    return send_file("index.html")


@app.post("/api/run")
def run():
    try:
        j = request.json
        raw = j["input"]
        data = bytes.fromhex(re.sub(r"\s", "", raw)) if j.get("fmt") == "hex" else raw.encode()
        p, trace = {"data": data, "meta": {"des_mode": j.get("des_mode", "ECB")}}, []
        if not j["steps"]:
            raise ValueError("Pipeline is empty - add at least one step")
        for s in j["steps"]:
            alg = ALGS[s["alg"]]
            if s["action"] not in alg.actions:
                raise ValueError(f'{s["alg"]} does not support "{s["action"]}"')
            out, meta = alg.run(p, s["action"], s.get("key", "").strip())
            p = {"data": out, "meta": {**p["meta"], **meta}}
            trace.append({"step": f'{s["alg"]} · {s["action"]}', "hex": out.hex(), "text": show(out), "meta": meta})
        return jsonify(ok=True, trace=trace)
    except Exception as ex:
        return err(ex)


@app.post("/api/keys")
def keys():
    try:
        alg, key = request.json["alg"], request.json.get("key", "").strip()
        r = {"fill": "", "info": {}}
        if alg == "SDES":
            k = "".join(secrets.choice("01") for _ in range(10))
            r = {"fill": k, "info": {"key": k, "K1": s_DES.generate_keys(k)[0], "K2": s_DES.generate_keys(k)[1]}}
        elif alg == "DES":
            k = secrets.token_hex(8)
            r = {"fill": k, "info": {"key": k, **{f"round key {i + 1}": v
                                                for i, v in enumerate(des_cipher.round_keys_hex(bytes.fromhex(k)))}}}
        elif alg == "RSA":
            d = rsa_gen(*([int(v) for v in key.split(",")] if key else []))
            r = {"fill": f"{d['p']},{d['q']}", "info": d}
        elif alg == "DH":
            fill = f"{RSA.random_prime(32)},5,{secrets.randbelow(10**6) + 2},{secrets.randbelow(10**6) + 2}"
            r = {"fill": fill, "info": ALGS["DH"].run({"data": b"", "meta": {}}, "exchange", fill)[1]}
        elif alg == "DSS":
            STATE.pop("dss", None)
            (p, q, g), x, y = get_dss()
            r["info"] = {"p bits": p.bit_length(), "q": str(q), "public key y": str(y)[:50] + "..."}
        return jsonify(ok=True, **r)
    except Exception as ex:
        return err(ex)


@app.post("/api/file/encrypt")
def file_encrypt():
    try:
        f, mode, integ = request.files["file"], request.form["mode"], request.form["integrity"]
        key, data, info = request.form.get("key", "").strip(), request.files["file"].read(), {}
        if mode == "hybrid":                  # random DES key, wrapped with RSA
            if key:
                pub = tuple(int(v) for v in key.split(","))
            else:
                pub = get_rsa()[0]
                info["RSA private key (n,d) - keep it"] = "%d,%d" % get_rsa()[1]
            k = secrets.token_bytes(8)
            wrapped = rsa_enc(k, pub)
        else:
            k = dkey(key) if key else secrets.token_bytes(8)
            if not key:
                info["generated DES key (hex) - keep it"] = k.hex()
        ct = des_cipher.encrypt(data, k, "CBC")
        pkg = {"filename": f.filename, "mode": mode, "cipher": "DES-CBC",
               "ciphertext": base64.b64encode(ct).decode()}
        if mode == "hybrid":
            pkg["encrypted_key"] = wrapped
        if integ in ("sha1", "md5"):
            pkg["integrity"] = {"type": integ, "value": (sha1 if integ == "sha1" else MD5.md5)(ct)}
        elif integ == "dss":
            (p, q, g), x, y = get_dss()
            r, s = Dss.sign(ct, x, (p, q, g))
            pkg["integrity"] = {"type": "dss", "r": str(r), "s": str(s),
                                "public": {"p": str(p), "q": str(q), "g": str(g), "y": str(y)}}
        return jsonify(ok=True, package=pkg, info=info)
    except Exception as ex:
        return err(ex)


@app.post("/api/file/decrypt")
def file_decrypt():
    try:
        try:
            pkg = json.loads(request.files["file"].read())
            ct = base64.b64decode(pkg["ciphertext"])
        except Exception:
            raise ValueError("Not a valid encrypted package - file is corrupted or wrong type")
        key, notes, ig = request.form.get("key", "").strip(), [], pkg.get("integrity")
        if ig:
            if ig["type"] == "dss":
                u = ig["public"]
                ok = Dss.verify(ct, (int(ig["r"]), int(ig["s"])), int(u["y"]), (int(u["p"]), int(u["q"]), int(u["g"])))
            else:
                ok = (sha1 if ig["type"] == "sha1" else MD5.md5)(ct) == ig["value"]
            if not ok:
                raise ValueError(f'Integrity check FAILED ({ig["type"].upper()}): the file was tampered with')
            notes.append(f'Integrity OK ({ig["type"].upper()})')
        if pkg["mode"] == "hybrid":
            priv = tuple(int(v) for v in key.split(",")) if key else get_rsa()[1]
            k = rsa_dec(pkg["encrypted_key"], priv)
            if len(k) != 8:
                raise ValueError("Wrong RSA private key")
        else:
            if not key:
                raise ValueError("DES key required")
            k = dkey(key)
        pt = des_cipher.decrypt(ct, k, "CBC")
        return jsonify(ok=True, filename=pkg["filename"], data=base64.b64encode(pt).decode(), notes=notes)
    except Exception as ex:
        return err(ex)


if __name__ == "__main__":
    app.run(debug=False)
