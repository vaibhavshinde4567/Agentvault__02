import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20): string {
  return encodeBase32(crypto.randomBytes(byteLength));
}

export function buildOtpAuthUri(params: {
  secret: string;
  accountEmail: string;
  issuer?: string;
}): string {
  const issuer = params.issuer ?? 'AgentVault';
  const label = encodeURIComponent(`${issuer}:${params.accountEmail}`);
  const qs = new URLSearchParams({
    secret: params.secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${qs.toString()}`;
}

export function computeTotpAtStep(secretBase32: string, step: number, digits = 6): string {
  const key = decodeBase32(secretBase32);
  const counterBuf = Buffer.alloc(8);
  const high = Math.floor(step / 0x100000000);
  const low = step >>> 0;
  counterBuf.writeUInt32BE(high, 0);
  counterBuf.writeUInt32BE(low, 4);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % 10 ** digits;
  return otp.toString().padStart(digits, '0');
}

export function generateTotpToken(secretBase32: string, nowMs = Date.now(), periodSeconds = 30): string {
  const step = Math.floor(nowMs / 1000 / periodSeconds);
  return computeTotpAtStep(secretBase32, step, 6);
}

export function verifyTotpToken(
  secretBase32: string,
  candidateCode: string,
  options: {
    nowMs?: number;
    periodSeconds?: number;
    windowSteps?: number;
    lastAcceptedStep?: number | null;
  } = {}
): { valid: boolean; matchedStep: number | null; reason?: 'FORMAT' | 'REPLAY' | 'MISMATCH' } {
  const normalized = candidateCode.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, matchedStep: null, reason: 'FORMAT' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const periodSeconds = options.periodSeconds ?? 30;
  const windowSteps = options.windowSteps ?? 1;
  const currentStep = Math.floor(nowMs / 1000 / periodSeconds);

  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = computeTotpAtStep(secretBase32, step, 6);
    const a = Buffer.from(normalized, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      if (typeof options.lastAcceptedStep === 'number' && step <= options.lastAcceptedStep) {
        return { valid: false, matchedStep: step, reason: 'REPLAY' };
      }
      return { valid: true, matchedStep: step };
    }
  }

  return { valid: false, matchedStep: null, reason: 'MISMATCH' };
}

export function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let i = 0; i < count; i++) {
    const bytes = crypto.randomBytes(8);
    let code = '';
    for (let j = 0; j < 8; j++) {
      if (j === 4) code += '-';
      code += charset[bytes[j] % charset.length];
    }
    codes.push(code);
  }
  return codes;
}
