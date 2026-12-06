# AgentVault — 3-Minute Live Demo Script

**Tagline:** *Trust Every Agent. Control Every Action.*  
**Pitch:** *"AgentVault is the safe vault for your digital life — and the only way an AI agent ever touches it."*

---

## Narrative: Why Maya Needs AgentVault

> Maya keeps bank logins, Wi-Fi passwords, passport expiries, and receipts scattered across phone notes. She wants an AI assistant to help shop and check accounts — **without ever handing the AI her actual passwords or unlimited credit card access.**

---

## Pre-Demo Checklist (30 Seconds Before Presenting)

1. Confirm server is running (`curl http://localhost:3000/health` returns `{ "ok": true }`).
2. Click **Launch Demo** on the login page (or sign in as Demo workspace `alex@agentvault.demo`).
3. Click **Reset Demo** in the top Demo banner (or run `POST /v1/demo/reset`) so agents, vaults, alerts, and the SHA-256 audit hash chain start from a clean baseline.
4. *(Offline / No-Gemini Fallback)*: If `GEMINI_API_KEY` is absent or network is offline, everything continues running deterministically (`reasoning_mode: "deterministic"`). Never apologize — point out that **authorization never relies on an LLM**.

---

## 3-Minute Walkthrough

### Step 1 — Value With Zero Agents (`0:00 – 0:40`)
- Open **Home** and **My Vault**.
- Show Maya's masked entries (logins, Wi-Fi password, passport expiry reminder) and point out the `30-day` expiry reminder banner.
- Click **Reveal Secret** -> Step-Up Re-authentication prompts for password -> reveals secret once (`Cache-Control: no-store`, auto-hides in 20s) and writes an audit entry.

### Step 2 — Security Checkup & 1-Tap Fix (`0:40 – 1:10`)
- Open **Security**.
- Point to the **Security Checkup** report (computed locally via HMAC comparison — zero third-party password sharing).
- Click **Fix Now** on a weak/reused password finding -> generates a hardened secret locally, re-encrypts it, marks the finding resolved, and displays the new password once.

### Step 3 — Plain-English Rules Before Turning On an Agent (`1:10 – 1:45`)
- Open **Advanced Tools -> Plain Rules & Policies** (or show Maya's helper agent).
- Type `"Never spend over ₹500"` -> click **Preview Rule** -> show exact compiled rule (`payment:purchase`, `max_amount: 500`) -> click **Confirm & Save Rule**.
- Type `"allow anything *"` -> show it immediately rejected with `UNPARSEABLE_RULE`.

### Step 4 — Live Attack Blocked & Vault Proxy Isolation (`1:45 – 2:30`)
- Open **Advanced Tools -> Live Security Lab**.
- Trigger **Scenario G — Vault Exfiltration Blocked** (plus **Scenario D — Prompt Injection** if time permits).
- Show the real `DENY` gateway decision, plain-language Incident Card (`Suspicious action blocked — no access was granted`), and open **Activity** to show plain-English receipts with working **Undo** on reversible grants (`delegation` / `approval`) vs honest `"Can't be undone"` labels.
- Open **Audit Centre** and click **Verify Full SHA-256 Chain** (`VALID`).

### Step 5 — Emergency Panic Button (`2:30 – 3:00`)
- Open **Security**, click **Emergency Stop All Agents**, type `STOP ALL`, and confirm.
- Show that all agents & delegations are immediately `REVOKED`, pending approvals are cancelled, and vault items are marked **Rotation Recommended**.
- Retry an agent call -> immediately blocked with `AGENT_REVOKED`.
- **Closing Line:** *"AgentVault works even if you never use an agent — and when you do, it is the only way that agent ever touches your digital life."*

---

## Reset After Demo

- Click **Reset Demo** in the top banner, **or** run:
```bash
curl -X POST http://localhost:3000/v1/demo/reset \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: AgentVault-SPA"
```
(Restores the isolated Demo workspace cleanly without modifying any registered personal accounts.)
