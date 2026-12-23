/* WireGuard keys in the browser. The panel is plain HTTP inside the tunnel, where
   WebCrypto is not available, so X25519 (RFC 7748) is done here with BigInt. */
(function () {
  'use strict';
  var P = (1n << 255n) - 19n;
  function mod(a) { a %= P; return a < 0n ? a + P : a; }
  function inv(a) { var r = 1n, e = P - 2n; for (; e > 0n; e >>= 1n) { if (e & 1n) r = mod(r * a); a = mod(a * a); } return r; }
  function base(k) {
    var n = 0n, i, x1 = 9n, x2 = 1n, z2 = 0n, x3 = 9n, z3 = 1n, swap = 0n, t;
    for (i = 31; i >= 0; i--) n = (n << 8n) | BigInt(k[i]);
    for (i = 254; i >= 0; i--) {
      var b = (n >> BigInt(i)) & 1n;
      if (swap ^ b) { t = x2; x2 = x3; x3 = t; t = z2; z2 = z3; z3 = t; }
      swap = b;
      var a = mod(x2 + z2), aa = mod(a * a), c = mod(x2 - z2), cc = mod(c * c), e = mod(aa - cc);
      var da = mod((x3 - z3) * a), cb = mod((x3 + z3) * c);
      x3 = mod((da + cb) * (da + cb)); z3 = mod(x1 * mod((da - cb) * (da - cb)));
      x2 = mod(aa * cc); z2 = mod(e * mod(aa + 121665n * e));
    }
    if (swap) { x2 = x3; z2 = z3; }
    var u = mod(x2 * inv(z2)), out = new Uint8Array(32);
    for (i = 0; i < 32; i++) { out[i] = Number(u & 255n); u >>= 8n; }
    return out;
  }
  function b64(a) { return btoa(String.fromCharCode.apply(null, a)); }
  function random() { return crypto.getRandomValues(new Uint8Array(32)); }
  window.BSKeys = {
    pair: function () { var k = random(); k[0] &= 248; k[31] = (k[31] & 127) | 64; return { priv: b64(k), pub: b64(base(k)) }; },
    psk: function () { return b64(random()); },
    pub: function (priv) { return b64(base(Uint8Array.from(atob(priv), function (c) { return c.charCodeAt(0); }))); }
  };
})();
