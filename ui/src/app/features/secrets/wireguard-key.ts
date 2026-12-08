/**
 * A new random 32-byte key, base64 as WireGuard writes keys (`wg genpsk`):
 * a VPN peer's preshared key (#498). Made in the browser and sent to the
 * node over the session's TLS, which agrees a post-quantum key (#496).
 */
export function wireguardKey(): string {
  const k = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...k));
}
