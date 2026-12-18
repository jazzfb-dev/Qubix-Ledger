"""Verify ML-DSA signatures produced by the TypeScript implementation using OpenSSL.
Reads JSON from stdin: [{alg, pk, msg, ctx, sig}]. Exit code 0 only if all verify."""
import json, sys
from cryptography.hazmat.primitives.asymmetric import mldsa
C = {"ML-DSA-44": mldsa.MLDSA44PublicKey, "ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
bad = 0; items = json.load(sys.stdin)
for x in items:
    try:
        ctx = bytes.fromhex(x["ctx"])
        C[x["alg"]].from_public_bytes(bytes.fromhex(x["pk"])).verify(bytes.fromhex(x["sig"]), bytes.fromhex(x["msg"]), ctx if ctx else None)
    except Exception as e:
        bad += 1; print("FAIL", x["alg"], repr(e), file=sys.stderr)
print(json.dumps({"checked": len(items), "failed": bad}))
sys.exit(1 if bad else 0)
