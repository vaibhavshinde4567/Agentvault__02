export interface ClientPasswordPolicyResult {
  valid: boolean;
  score: number;
  label: 'Weak' | 'Fair' | 'Strong' | 'Hardened';
  checks: {
    min_length: boolean;
    has_uppercase: boolean;
    has_lowercase: boolean;
    has_number: boolean;
    has_special: boolean;
  };
  errors: string[];
}

export function evaluatePasswordStrength(password: string): ClientPasswordPolicyResult {
  const checks = {
    min_length: password.length >= 10,
    has_uppercase: /[A-Z]/.test(password),
    has_lowercase: /[a-z]/.test(password),
    has_number: /\d/.test(password),
    has_special: /[^A-Za-z0-9\s]/.test(password),
  };

  const errors: string[] = [];
  if (!checks.min_length) errors.push('Use at least 10 characters');
  if (!checks.has_uppercase) errors.push('Include an uppercase letter');
  if (!checks.has_lowercase) errors.push('Include a lowercase letter');
  if (!checks.has_number) errors.push('Include at least one digit');
  if (!checks.has_special) errors.push('Include a special character (e.g. !@#$%)');

  const passedCount = Object.values(checks).filter(Boolean).length;
  const lengthBonus = password.length >= 14 ? 15 : password.length >= 12 ? 8 : 0;
  const score = Math.min(100, passedCount * 17 + lengthBonus);

  const label: ClientPasswordPolicyResult['label'] =
    score >= 85 && errors.length === 0
      ? 'Hardened'
      : errors.length === 0
        ? 'Strong'
        : score >= 50
          ? 'Fair'
          : 'Weak';

  return {
    valid: errors.length === 0,
    score,
    label,
    checks,
    errors,
  };
}
