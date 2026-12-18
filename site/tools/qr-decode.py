"""Decode the matrices from qr-test.cjs with OpenCV and check each round-trips exactly."""
import json, os, sys
import numpy as np, cv2
cases = json.load(open(os.path.join(os.path.dirname(__file__), 'qr-matrices.json')))
bad = 0
for c in cases:
    m = np.array(c['m'], dtype=np.uint8); n = m.shape[0]
    img = np.full((n + 8, n + 8), 255, np.uint8); img[4:4 + n, 4:4 + n] = (1 - m) * 255
    img = cv2.resize(img, ((n + 8) * 10, (n + 8) * 10), interpolation=cv2.INTER_NEAREST)
    s, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    ok = s == c['t']; bad += not ok
    print(n, 'OK' if ok else 'FAIL', c['t'][:50])
sys.exit(1 if bad else 0)
