// FILE PATH: lib/ipRegistry.js
// Off kora ache. Notun rule ekhane add korben.
export const IP_SIGNUP_VELOCITY_WINDOW_MS = 3 * 60 * 1000;
export const IP_SIGNUP_VELOCITY_THRESHOLD = 15;
export function getClientIp(req) {
  // Cloudflare sets cf-connecting-ip itself and a client cannot fake it. The first x-forwarded-for value CAN be faked
  // (a hacker sends his own header), which would let him dodge the IP signup lock and the shared-IP checks, so it is only the fallback.
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  if (req.headers['x-real-ip']) return String(req.headers['x-real-ip']).trim();
  return req.socket?.remoteAddress || 'unknown';
}

export const recordSignupAndCheckVelocity = async () => ({ count: 0 });
export const registryKey = () => null;
export const checkDevice = async () => ({ blocked: false, key: null });
export async function claimDevice() {}
export const claimDeviceForUser = async () => ({ ok: true });
export const getOwnerPublicInfo = async () => null;
