/**
 * Synthetic credential values for tests, assembled from fragments at runtime.
 *
 * The same rule the secretguard project follows: a contiguous credential-shaped
 * string in a tracked file is indistinguishable from a real leak to GitHub
 * Push Protection and to downstream scanners, so the literals never exist on
 * disk together. Format-exactness of every value here is asserted by
 * tests/secrets.test.js, not by eye. Nothing below has ever authenticated
 * anywhere.
 */
const ALPHA = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
const rep = (seed, n) => {
  let out = "";
  while (out.length < n) out += seed;
  return out.slice(0, n);
};
export const join = (...parts) => parts.join("");

export const synthetic = {
  githubPat: join("ghp_", rep(ALPHA, 36)),
  awsAccess: join("AKIA", "Q7Z3LMNB4XKP2RVT"),
  stripeLive: join("sk_live_", "8KzR3mNpQ2sTvW7yB4cD6eFg"),
  npmToken: join("npm_", rep(ALPHA, 36)),
  sendgrid: join("SG.", "AbCdEfGhIjKlMnOpQrSt12", ".", "uvWxYz0123456789AbCdEfGhIjKlMnOpQrSt"),
};
