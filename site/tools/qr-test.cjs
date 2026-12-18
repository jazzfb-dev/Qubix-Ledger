// Encodes test strings with the site's QR encoder and writes module matrices for decoding.
// Run: node site/tools/qr-test.cjs && python3 site/tools/qr-decode.py   (needs opencv-python)
const { qrEncode } = require('./qr.cjs');
const tests = ['bitcoin:bc1q9tvrxadr2h5vpjxkp7565smnaj9dpcxcaz0u9z', 'HELLO', 'x'.repeat(150)];
require('fs').writeFileSync(__dirname + '/qr-matrices.json', JSON.stringify(tests.map(t => ({ t, m: qrEncode(t).map(r => r.map(c => (c ? 1 : 0))) }))));
console.log('wrote', tests.length, 'matrices');
