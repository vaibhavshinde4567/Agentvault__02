#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config({ path: path.resolve(process.cwd(), '.env') });

const REQUIRED_MIGRATIONS = [
  '0001_agentvault_schema_and_rls.sql',
  '0002_auth_rbac_mfa_rls.sql',
  '0003_sentinel_2_schema_and_rls.sql',
  '0004_private_judge_environment.sql',
  '0005_vault_and_protection.sql',
  '0006_sentinel_real_agent_and_demobank.sql',
  '0007_durable_security_state_and_tx_audit.sql',
];

const migrationsDir = path.resolve(process.cwd(), 'supabase', 'migrations');

console.log('AgentVault — Bring Your Own Supabase Setup Helper\n');

const missingFiles = REQUIRED_MIGRATIONS.filter((file) => !fs.existsSync(path.join(migrationsDir, file)));
if (missingFiles.length > 0) {
  console.error(`Missing migration files under supabase/migrations/: ${missingFiles.join(', ')}`);
  process.exit(1);
}

const discoveredMigrations = fs
  .readdirSync(migrationsDir)
  .filter((name) => /^\d{4}_.*\.sql$/.test(name))
  .sort((a, b) => a.localeCompare(b));

console.log('Ordered idempotent migrations verified:');
for (const file of discoveredMigrations) {
  console.log(`  - supabase/migrations/${file}`);
}
console.log('');

const supabaseUrl = (process.env.SUPABASE_URL || '').trim();
const supabaseDbUrl = (process.env.SUPABASE_DB_URL || process.env.AGENTVAULT_DATABASE_URL || '').trim();

if (!supabaseUrl) {
  console.log('SUPABASE_URL is currently empty in .env.');
  console.log('To use Zero-Config Local Mode (SQLite), you do NOT need to run this script.');
  console.log('\nTo enable Bring-Your-Own-Supabase Mode:');
  console.log('1. Create a new Supabase project at https://supabase.com/dashboard');
  console.log('2. Set SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_DB_URL in .env');
  console.log('3. Re-run: node scripts/setup-supabase.mjs');
  process.exit(0);
}

if (!supabaseDbUrl || supabaseDbUrl.includes('<password>') || supabaseDbUrl.includes('<your-')) {
  console.log(`SUPABASE_URL detected: ${supabaseUrl}`);
  console.log('SUPABASE_DB_URL is not configured with a live PostgreSQL connection string yet.');
  console.log('\nManual option: Open Supabase Dashboard -> SQL Editor and run each file in order:');
  for (const file of discoveredMigrations) {
    console.log(`  supabase/migrations/${file}`);
  }
  process.exit(0);
}

let hasPsql = false;
try {
  execFileSync('psql', ['--version'], { stdio: 'ignore' });
  hasPsql = true;
} catch {
  hasPsql = false;
}

if (!hasPsql) {
  console.log('psql CLI was not found on PATH.');
  console.log('Install PostgreSQL client tools OR run the ordered SQL files in Supabase SQL Editor:');
  for (const file of discoveredMigrations) {
    console.log(`  supabase/migrations/${file}`);
  }
  process.exit(0);
}

console.log('Applying ordered migrations via psql...\n');
for (const file of discoveredMigrations) {
  const fullPath = path.join(migrationsDir, file);
  console.log(`Applying ${file}...`);
  execFileSync('psql', [supabaseDbUrl, '-v', 'ON_ERROR_STOP=1', '-f', fullPath], {
    stdio: 'inherit',
  });
}
console.log('\nAll AgentVault Supabase migrations applied cleanly.');
