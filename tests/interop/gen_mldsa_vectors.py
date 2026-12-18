"""Generate ML-DSA known-answer vectors with OpenSSL (via pyca/cryptography >= 47).
Usage: python3 tests/interop/gen_mldsa_vectors.py > tests/vectors/mldsa-openssl.json"""
import json, os, sys
from cryptography.hazmat.primitives.asymmetric import mldsa
algs = [("ML-DSA-44", mldsa.MLDSA44PrivateKey), ("ML-DSA-65", mldsa.MLDSA65PrivateKey), ("ML-DSA-87", mldsa.MLDSA87PrivateKey)]
out = []
for name, cls in algs:
    for i in range(4):
        seed = os.urandom(32); sk = cls.from_seed_bytes(seed)
        msg = os.urandom([0, 1, 32, 200][i]); ctx = [b"", b"QUBIX-LEDGER/BIND/v1", b"x", os.urandom(255)][i]
        sig = sk.sign(msg, ctx if ctx else None)
        out.append(dict(alg=name, seed=seed.hex(), pk=sk.public_key().public_bytes_raw().hex(), msg=msg.hex(), ctx=ctx.hex(), sig=sig.hex()))
json.dump({"source": "OpenSSL via pyca/cryptography", "vectors": out}, sys.stdout, indent=1)
