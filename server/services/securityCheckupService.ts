import type { DatabaseSync } from 'node:sqlite';
import {
  decryptVaultField,
  generateId,
  validatePasswordPolicy,
} from '../core/crypto.ts';
import type { AuthenticatedOwner } from '../core/types.ts';
import { appendAuditEvent } from './auditService.ts';
import { listOwnerAgents, rotateAgentCredential, transitionAgentStatus } from './identityService.ts';
import { createNewPolicyVersion, listOwnerPolicies } from './policyService.ts';
import { generateStrongVaultPassword, updateVaultItem } from './vaultService.ts';

export type SecurityFindingCategory =
  | 'weak_password'
  | 'reused_password'
  | 'broad_grant'
  | 'expired_credential'
  | 'missing_mfa'
  | 'rotation_needed';

export interface SecurityCheckupFinding {
  id: string;
  owner_user_id: string;
  category: SecurityFindingCategory;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  target_type: 'vault_item' | 'agent' | 'policy' | 'user';
  target_id: string;
  title: string;
  plain_explanation: string;
  fix_action: string;
  fix_label: string;
  resolved: boolean;
  created_at: string;
  updated_at: string;
}

export interface SecurityCheckupReport {
  checked_at: string;
  status_label: 'Healthy' | 'Attention Suggested' | 'Needs Action';
  counts: {
    open_findings: number;
    critical_or_high: number;
    weak_or_reused_passwords: number;
    broad_or_expired_grants: number;
    missing_mfa: number;
  };
  findings: SecurityCheckupFinding[];
}

function fixLabelForAction(category: SecurityFindingCategory): string {
  switch (category) {
    case 'weak_password':
    case 'reused_password':
    case 'rotation_needed':
      return 'Generate Strong Password';
    case 'broad_grant':
      return 'Require Approval Before Action';
    case 'expired_credential':
      return 'Renew Agent Credential';
    case 'missing_mfa':
      return 'Set Up Two-Factor Security';
  }
}

export function runSecurityCheckup(db: DatabaseSync, ownerId: string): SecurityCheckupReport {
  const now = new Date().toISOString();
  const nowMs = Date.now();

  const discovered: Array<{
    category: SecurityFindingCategory;
    severity: SecurityCheckupFinding['severity'];
    target_type: SecurityCheckupFinding['target_type'];
    target_id: string;
    title: string;
    plain_explanation: string;
    fix_action: string;
  }> = [];

  // 1. Check owner vault passwords locally (never transmitted externally)
  const vaultRows = db
    .prepare(
      `SELECT id, category, title, encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version, expires_at, rotate_recommended
       FROM vault_items WHERE owner_user_id = ?`
    )
    .all(ownerId) as Array<Record<string, unknown>>;

  const hmacCounts = new Map<string, Array<{ id: string; title: string }>>();

  for (const row of vaultRows) {
    const itemId = String(row.id);
    const title = String(row.title);
    const category = String(row.category);

    if (row.secret_hmac) {
      const h = String(row.secret_hmac);
      const arr = hmacCounts.get(h) ?? [];
      arr.push({ id: itemId, title });
      hmacCounts.set(h, arr);
    }

    let alreadyFlaggedRotation = false;
    if (Number(row.rotate_recommended ?? 0) === 1) {
      alreadyFlaggedRotation = true;
      discovered.push({
        category: 'rotation_needed',
        severity: 'HIGH',
        target_type: 'vault_item',
        target_id: itemId,
        title: `Password rotation recommended for ${title}`,
        plain_explanation: `You triggered an emergency stop or flagged '${title}' for rotation. Replace this password with a fresh one.`,
        fix_action: 'rotate_vault_password',
      });
    }

    if (category === 'login' && row.encrypted_secret && row.secret_nonce && row.secret_tag) {
      let plain: string | null = null;
      try {
        plain = decryptVaultField(
          {
            ciphertext: String(row.encrypted_secret),
            nonce: String(row.secret_nonce),
            tag: String(row.secret_tag),
            key_version: Number(row.key_version ?? 1),
          },
          itemId,
          ownerId
        );
      } catch {
        if (!alreadyFlaggedRotation) {
          discovered.push({
            category: 'rotation_needed',
            severity: 'HIGH',
            target_type: 'vault_item',
            target_id: itemId,
            title: `Re-encryption needed for ${title}`,
            plain_explanation: `The saved secret for '${title}' could not be decrypted under the active vault key. Generate and save a new password to recover this entry.`,
            fix_action: 'rotate_vault_password',
          });
        }
        plain = null;
      }
      if (plain !== null) {
        try {
          const policyCheck = validatePasswordPolicy(plain);
          if (!policyCheck.valid) {
            discovered.push({
              category: 'weak_password',
              severity: 'HIGH',
              target_type: 'vault_item',
              target_id: itemId,
              title: `Weak password stored for ${title}`,
              plain_explanation: `'${title}' has a password that is short or easy to guess (${policyCheck.errors[0] ?? 'low complexity'}).`,
              fix_action: 'rotate_vault_password',
            });
          }
        } finally {
          plain = null;
        }
      }
    }
  }

  for (const [, items] of hmacCounts.entries()) {
    if (items.length > 1) {
      for (const item of items.slice(1)) {
        discovered.push({
          category: 'reused_password',
          severity: 'MEDIUM',
          target_type: 'vault_item',
          target_id: item.id,
          title: `Reused password on ${item.title}`,
          plain_explanation: `'${item.title}' uses the exact same password as another entry in your vault. Using unique passwords stops one leak from unlocking multiple accounts.`,
          fix_action: 'rotate_vault_password',
        });
      }
    }
  }

  // 2. Check owner agent permissions & credentials
  const agents = listOwnerAgents(db, ownerId);
  const policies = listOwnerPolicies(db, ownerId);

  for (const ag of agents) {
    if (ag.status === 'ACTIVE') {
      const creds = db
        .prepare('SELECT expires_at, revoked_at FROM agent_credentials WHERE agent_id = ? ORDER BY created_at DESC LIMIT 3')
        .all(ag.id) as Array<{ expires_at: string; revoked_at: string | null }>;
      const validCred = creds.find((c) => !c.revoked_at && Date.parse(c.expires_at) > nowMs);
      if (creds.length > 0 && !validCred) {
        discovered.push({
          category: 'expired_credential',
          severity: 'MEDIUM',
          target_type: 'agent',
          target_id: ag.id,
          title: `Expired key for ${ag.name}`,
          plain_explanation: `${ag.name} is marked active, but its API access key expired. Renew its key or pause the agent.`,
          fix_action: 'rotate_agent_credential',
        });
      }

      const activePolicy = policies.find((p) => p.subject_agent_id === ag.id && p.status === 'ACTIVE');
      if (activePolicy) {
        for (const r of activePolicy.rules) {
          const isSensitiveAllow =
            r.effect === 'ALLOW' &&
            (r.resource === 'payment' || r.resource === 'vault' || r.resource === 'email' || r.resource === '*');
          if (isSensitiveAllow) {
            discovered.push({
              category: 'broad_grant',
              severity: r.resource === 'payment' || r.resource === 'vault' ? 'HIGH' : 'MEDIUM',
              target_type: 'policy',
              target_id: `${ag.id}:${r.id}`,
              title: `${ag.name} can ${r.action} ${r.resource} without asking`,
              plain_explanation: `Your current rule lets ${ag.name} run '${r.resource}:${r.action}' automatically. Switching it to require your approval first is safer.`,
              fix_action: 'tighten_policy_rule',
            });
          }
        }
      }
    }
  }

  // 3. Check MFA status
  const userRow = db
    .prepare('SELECT mfa_enabled FROM users WHERE auth_user_id = ?')
    .get(ownerId) as { mfa_enabled: number } | undefined;
  if (userRow && Number(userRow.mfa_enabled ?? 0) === 0) {
    discovered.push({
      category: 'missing_mfa',
      severity: 'MEDIUM',
      target_type: 'user',
      target_id: ownerId,
      title: 'Two-factor verification (2FA) is turned off',
      plain_explanation:
        'Adding an authenticator app protects your vault secrets and emergency controls even if someone learns your password.',
      fix_action: 'open_mfa_settings',
    });
  }

  // Sync findings table cleanly (mark stale open findings resolved if condition disappeared)
  db.prepare('DELETE FROM security_findings WHERE owner_user_id = ? AND resolved = 0').run(ownerId);

  const insertStmt = db.prepare(
    `INSERT INTO security_findings (
      id, owner_user_id, category, severity, target_type, target_id,
      title, plain_explanation, fix_action, resolved, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
  );

  const findings: SecurityCheckupFinding[] = discovered.map((d) => {
    const id = generateId('fnd');
    insertStmt.run(
      id,
      ownerId,
      d.category,
      d.severity,
      d.target_type,
      d.target_id,
      d.title,
      d.plain_explanation,
      d.fix_action,
      now,
      now
    );
    return {
      id,
      owner_user_id: ownerId,
      category: d.category,
      severity: d.severity,
      target_type: d.target_type,
      target_id: d.target_id,
      title: d.title,
      plain_explanation: d.plain_explanation,
      fix_action: d.fix_action,
      fix_label: fixLabelForAction(d.category),
      resolved: false,
      created_at: now,
      updated_at: now,
    };
  });

  const criticalOrHigh = findings.filter((f) => f.severity === 'HIGH' || f.severity === 'CRITICAL').length;
  const status_label: SecurityCheckupReport['status_label'] =
    criticalOrHigh > 0 ? 'Needs Action' : findings.length > 0 ? 'Attention Suggested' : 'Healthy';

  return {
    checked_at: now,
    status_label,
    counts: {
      open_findings: findings.length,
      critical_or_high: criticalOrHigh,
      weak_or_reused_passwords: findings.filter(
        (f) => f.category === 'weak_password' || f.category === 'reused_password' || f.category === 'rotation_needed'
      ).length,
      broad_or_expired_grants: findings.filter(
        (f) => f.category === 'broad_grant' || f.category === 'expired_credential'
      ).length,
      missing_mfa: findings.filter((f) => f.category === 'missing_mfa').length,
    },
    findings,
  };
}

export function applyCheckupFix(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  findingId: string
):
  | {
      ok: true;
      finding_id: string;
      resolved: boolean;
      message: string;
      navigate_to?: 'settings';
      generated_secret_preview?: string | null;
      rotated_agent_key?: { agent_name: string; key_prefix: string; raw_api_key: string } | null;
    }
  | { ok: false; status: number; error: string; message: string } {
  const row = db
    .prepare('SELECT * FROM security_findings WHERE id = ? AND owner_user_id = ?')
    .get(findingId, owner.auth_user_id) as Record<string, unknown> | undefined;

  if (!row) {
    return { ok: false, status: 404, error: 'FINDING_NOT_FOUND', message: 'Security checkup finding not found.' };
  }

  const fixAction = String(row.fix_action);
  const targetId = String(row.target_id);
  const now = new Date().toISOString();

  if (fixAction === 'rotate_vault_password') {
    const newPassword = generateStrongVaultPassword(20);
    const updated = updateVaultItem(db, owner.auth_user_id, targetId, {
      secret: newPassword,
      rotate_recommended: false,
    });
    if (!updated) {
      return { ok: false, status: 404, error: 'VAULT_ITEM_NOT_FOUND', message: 'Vault item no longer exists.' };
    }
    db.prepare('UPDATE security_findings SET resolved = 1, updated_at = ? WHERE id = ?').run(now, findingId);
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: owner.auth_user_id,
      actor: owner.auth_user_id,
      parent_chain: [],
      tool: 'security_checkup',
      action: 'fix_vault_password',
      resource: targetId,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: `Generated and encrypted a strong unique password for vault item '${updated.title}'.`,
    });
    return {
      ok: true,
      finding_id: findingId,
      resolved: true,
      message: `Saved a new strong encrypted password for '${updated.title}'. Update that account online with the new password if it is an external login.`,
      generated_secret_preview: newPassword,
    };
  }

  if (fixAction === 'tighten_policy_rule') {
    const [agentId, ruleId] = targetId.split(':');
    const policies = listOwnerPolicies(db, owner.auth_user_id);
    const active = policies.find((p) => p.subject_agent_id === agentId && p.status === 'ACTIVE');
    if (!active) {
      return { ok: false, status: 404, error: 'POLICY_NOT_FOUND', message: 'Active agent policy not found.' };
    }
    const nextRules = active.rules.map((r) => ({
      resource: r.resource,
      action: r.action,
      effect: r.id === ruleId ? ('APPROVAL_REQUIRED' as const) : r.effect,
      constraints: r.constraints,
      priority: r.priority,
      expires_at: r.expires_at,
    }));
    const published = createNewPolicyVersion(db, {
      owner_user_id: owner.auth_user_id,
      subject_agent_id: agentId,
      name: `${active.name.replace(/ v\d+$/i, '')} v${active.version + 1}`,
      rules: nextRules,
    });
    db.prepare('UPDATE security_findings SET resolved = 1, updated_at = ? WHERE id = ?').run(now, findingId);
    return {
      ok: true,
      finding_id: findingId,
      resolved: true,
      message: `Updated rule to require your explicit approval (policy v${published.version}).`,
    };
  }

  if (fixAction === 'rotate_agent_credential') {
    const agent = listOwnerAgents(db, owner.auth_user_id).find((a) => a.id === targetId);
    if (!agent) {
      return { ok: false, status: 404, error: 'AGENT_NOT_FOUND', message: 'Agent not found.' };
    }
    if (agent.status === 'REVOKED') {
      transitionAgentStatus(db, owner.auth_user_id, targetId, 'SUSPENDED');
    }
    const rot = rotateAgentCredential(db, owner.auth_user_id, targetId);
    if (!rot) {
      return { ok: false, status: 409, error: 'ROTATION_FAILED', message: 'Unable to rotate credential for revoked agent.' };
    }
    db.prepare('UPDATE security_findings SET resolved = 1, updated_at = ? WHERE id = ?').run(now, findingId);
    return {
      ok: true,
      finding_id: findingId,
      resolved: true,
      message: `Issued fresh time-boxed credential for ${agent.name} (${rot.key_prefix}).`,
      rotated_agent_key: {
        agent_name: agent.name,
        key_prefix: rot.key_prefix,
        raw_api_key: rot.raw_api_key,
      },
    };
  }

  if (fixAction === 'open_mfa_settings') {
    return {
      ok: true,
      finding_id: findingId,
      resolved: false,
      navigate_to: 'settings',
      message: 'Opening Security & Access Control so you can enroll your authenticator app.',
    };
  }

  return { ok: false, status: 400, error: 'UNSUPPORTED_FIX', message: 'Unsupported finding fix action.' };
}
