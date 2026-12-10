# IR Simulator Dojo

**Incident response practice in your browser.** IR Simulator Dojo drops you into a realistic security incident at a fictional company. A ticket lands in your queue, the sign-in logs tell a story, a manager wants the user back online *now*, and a teammate has a "quick fix" waiting in a pull request. You investigate and respond with mock identity, ticketing, chat and code-review tools while the clock runs. Every scenario hides a fixed number of planted errors, from attacker sign-ins to weak controls and bad advice from teammates, and you flag each one where you find it. When you close the ticket, the simulator grades you: PASS/FAIL, a score, the errors you caught and missed (linked to the exact evidence), any risky actions, and a model answer. It is a static site with zero dependencies, built for interview practice and for learning the identity-investigation workflow.

> **Play it:** https://llotdbtz.github.io/ir-simulator-dojo/

![Demo: investigating scenario 1 in the sign-in and audit logs, rejecting a risky pull request, containing the account, flagging the planted errors, and getting a PASS with 100](docs/demo.png)

| Investigate: a replayed token in the sign-in logs | Flag a planted error, with your reason |
|---|---|
| ![Sign-in log detail showing "MFA requirement satisfied by claim in the token"](docs/screenshots/sign-in-logs.png) | ![Flag dialog on the attacker-registered authenticator](docs/screenshots/flag-dialog.png) |
| **Review your findings** | **Review the change request** |
| ![Findings page with eight flagged errors and reasons](docs/screenshots/findings.png) | ![Pull request excluding the victim from MFA](docs/screenshots/code-review.png) |
| **Enterprise app permissions** (scenario 2) | **Risk detection** (scenario 3) |
| ![Delegated permission grants for a malicious app](docs/screenshots/enterprise-app.png) | ![Anomalous token risk detection linked to its sign-in](docs/screenshots/risk-detection.png) |
| **Privileged roles** (scenario 4) | **The escalation in the audit log** (scenario 4) |
| ![Privileged Role Administrator: a PIM activation and a standing eligibility with no end date](docs/screenshots/roles.png) | ![Audit entry: Global Administrator assigned to the backdoor account](docs/screenshots/audit-escalation.png) |
| **A password spray in the sign-in log** (scenario 5) | **Password spray detections** (scenario 5) |
| ![Sign-in log filtered to 192.0.2.: dozens of accounts failing with 50126 from rotating hosting-provider addresses, and one single-factor success](docs/screenshots/spray-sign-ins.png) | ![Risk detections: password spray on the five accounts whose passwords the attacker validated](docs/screenshots/spray-detections.png) |
| **An app's credentials** (scenario 6) | **A service principal sign-in** (scenario 6) |
| ![App registration: a legitimate certificate next to a client secret added at midnight and valid for two years](docs/screenshots/app-credentials.png) | ![Service principal sign-in: the app authenticated with a client secret, and the credential key ID matches the rogue secret](docs/screenshots/app-signin.png) |
| **What the service desk did** (scenario 7) | **What the caller was given** (scenario 7) |
| ![Service desk ticket: the caller verified only with an employee ID and a manager's name, then MFA removed, password reset and a Temporary Access Pass read out](docs/screenshots/helpdesk-ticket.png) | ![The CFO's authentication methods: an 8-hour multi-use Temporary Access Pass still active, and the attacker's Pixel 8 Pro Authenticator](docs/screenshots/tap-methods.png) |
| **Sign-ins by authentication protocol** (scenario 8) | **The device code block, left in report-only** (scenario 8) |
| ![Sign-in log filtered to authentication protocol: device code; the victim's sign-in looks clean apart from the protocol](docs/screenshots/devicecode-signins.png) | ![CA005: Block device code flow, report-only, with its authentication flows condition and the documented Teams Room exception](docs/screenshots/ca005.png) |
| **Leavers who are still enabled** (scenario 9) | **A leaver's account, still in use** (scenario 9) |
| ![Users view "Left the organization, still enabled": two former employees, one of them signing in today](docs/screenshots/leavers-view.png) | ![User overview: leave date 30 October (left 47 days ago), account enabled, last successful sign-in this morning](docs/screenshots/leaver-overview.png) |
| **Team chat under pressure** | **Close the ticket** |
| ![Manager asking for access to be restored](docs/screenshots/chat.png) | ![Close dialog listing flagged findings with reasons, and closure notes](docs/screenshots/close-ticket.png) |
| **Results: PASS** | **Results: FAIL on a critical** |
| ![PASS with 100, 8 of 8 errors caught](docs/screenshots/results-pass.png) | ![FAIL despite a score of 87: approving PR #214 is a critical failure, and a decoy was flagged](docs/screenshots/results-fail.png) |

**Debrief:** every planted error, whether you caught it, your reason, and the points, next to the response actions you took.

![Scoring breakdown: required actions and planted errors caught with reasons](docs/screenshots/results-breakdown.png)

## How to play

1. **Start a scenario** from the landing page and read the briefing.
2. **Triage.** Open the ticket assigned to you in **Tickets**. Watch **Chat** and **Code review**: teammates message you as the morning goes on.
3. **Investigate** in the **Identity console**:
   - Sign-in logs: filter by user or app, status, error code, IP, location, application, sign-in type (interactive, non-interactive, service principal) or authentication protocol (for example device code), and open a row for the basic info, location, device, authentication details and Conditional Access results.
   - Audit logs; users with their lifecycle (leave date, last successful sign-in, views for leavers still enabled and accounts inactive 90+ days), authentication methods, groups, devices and roles; roles and PIM eligibilities; Conditional Access policies; enterprise applications and app registrations (owners, certificates and secrets, permissions); consent settings; risky users and risk detections.
4. **Respond.** Contain the threat: disable or enable accounts, reset passwords, revoke sessions, delete authentication methods, manage group membership, CA exclusions and policy state, remove role assignments, app credentials, owners and permissions, revoke consent grants, disable apps and devices, and confirm or dismiss user risk. Handle the pull request (comment, approve, request changes, merge or close) and keep stakeholders updated in chat.
5. **Control time.** The clock runs in simulated time. Use the speed control (pause, 1×, 2×, 5×, 10×) or **Skip to next event** in the top bar. Keyboard: <kbd>1</kbd>–<kbd>5</kbd> switch tools, <kbd>p</kbd> pauses, <kbd>n</kbd> skips, <kbd>+</kbd>/<kbd>-</kbd> change speed, <kbd>?</kbd> lists all shortcuts. Single-key shortcuts can be switched off from **Keyboard shortcuts** in the tool rail.
6. **Flag the planted errors.** The briefing tells you how many there are. Use **⚑ Flag** on the evidence wherever you find it (a sign-in, audit entry, authentication method, app, grant, device, risk detection, policy, PR, chat message or ticket comment), and review them on the **Findings** page, where you can add a one-line reason to each flag (not scored, but shown in your debrief next to the error it caught). Flagging something harmless is a false positive and costs points; some evidence is a deliberate decoy.
7. **Close the ticket** with closure notes covering root cause, evidence, timeline, scope, containment and recommendations. This ends the run and opens the results.

Progress is saved in your browser as you play (localStorage, nothing leaves the page). If you reload or close the tab, the landing page offers to **Resume** where you left off, with the clock paused. After you close the ticket it offers **View results** instead (the run is replayed and graded again, with the same result). Exiting the scenario clears the save.
8. **Debrief.** See which errors you caught and missed, follow the evidence links (the environment reopens read-only), compare your notes with the model answer, and **Replay**.

**Scoring:** response actions (60 points: containment steps, rejecting the bad change, communicating) plus planted errors caught (40 points, minus false positives). The attacker also keeps trying during the exercise: each attempt that still gets in (because you hadn't contained them yet, or let them back in) costs 5 points, and the debrief links to the sign-in. PASS needs 70+ and no critical fail. A critical fail is a dangerous action such as approving the bad PR, and it is an automatic FAIL. Closure notes are not scored; compare them with the model answer.

### Run it locally

ES modules must be served over HTTP, so open the app through a local static server rather than from disk:

```bash
npm start                 # zero-dependency Node server → http://localhost:8080
# or
python -m http.server 8080
```

Run the tests (Node 22+, no install step):

```bash
npm test             # unit tests: engine and grader (node:test)
npm run e2e          # end-to-end playtest in headless Chrome/Edge
npm run demo         # re-record the README demo (docs/demo.png)
npm run screenshots  # re-capture the README screenshots (docs/screenshots/)
```

The end-to-end playtest serves this checkout on a random local port and plays every scenario through the real UI twice: a perfect run (must PASS with 100) and a run with a critical mistake (must FAIL on that critical). Each scenario's runs live in `tools/e2e/scenarios/`; use `--scenario <id>` to play just one. It needs Chrome, Chromium or Edge; set `BROWSER_PATH` if yours isn't found. Options: `--url <site>` tests a deployed copy, `--shots <dir>` saves screenshots, and `--headed` lets you watch it play. CI runs it on every push and pull request; the site only deploys when both the unit tests and the playtest pass.

The demo at the top of this page is generated, not screen-recorded: `npm run demo` plays the scenario 1 perfect run through the same driver, captures captioned frames at its key moments and writes them as an animated PNG (`tools/demo/`, no dependencies). The screenshots are generated the same way: `npm run screenshots` takes each one at a labeled moment of a playtest run. Re-run both after UI changes.

## Scenarios

| # | Scenario | Status |
|---|---|---|
| 1 | **MFA fatigue → compromised account.** A finance user is push-bombed overnight, approves one prompt, and the attacker registers their own authenticator, signs in from a second country and accesses mail and SharePoint. Manager pressure, an "add her to the exclusion group" suggestion, and a PR that does exactly that. | ✅ Playable |
| 2 | **OAuth consent phishing.** A sales rep approves a "document viewer" app from a partner-themed lure. The unverified multi-tenant app reads and sends mail as its victims, spreads the lure internally, and two more users consent without reporting it. Sales insists it's a partner tool, a PR asks for tenant-wide admin consent, and a second PR proposes the real fix. | ✅ Playable |
| 3 | **Token theft / impossible travel.** Two atypical-travel alerts. One is a finance controller on a business trip using the corporate VPN. The other is an HR partner whose session was stolen through an adversary-in-the-middle proxy and replayed without an MFA prompt, then used to register a device. Pressure to bulk-dismiss, and a PR that would trust the attacker's own IP range. | ✅ Playable |
| 4 | **Privilege escalation.** A helpdesk analyst's account activates a forgotten PIM eligibility over lunch, creates a backdoor Global Administrator disguised as a sync account, exempts it from MFA and switches off the admin device policy. Take the tenant back in the right order without breaking break-glass, directory sync or legitimate admins. | ✅ Playable |
| 5 | **Password spray.** One password per wave against almost every account overnight, from rotating hosting-provider addresses. Most attempts fail; find the two accounts that got in (stale "temporary" MFA exclusions) and the three whose passwords were validated where MFA held. Contain them in the right order, while a teammate wants to block IPs on the office firewall and a PR would exclude field sales from MFA. | ✅ Playable |
| 6 | **App credential backdoor.** A trusted in-house app read mail across 41 mailboxes overnight, but nobody signed in as it: a developer's phished session added a client secret to the app. Tie the app's service principal sign-ins to that exact credential, evict the attacker in the right order (resetting the user isn't enough), and keep month-end invoice processing running on the legitimate certificate. | ✅ Playable |
| 7 | **Help desk social engineering.** A caller posing as the CFO talked the service desk into removing her MFA, resetting her password and reading out a Temporary Access Pass; the attacker registered their own Authenticator and asked Accounts Payable for a $186,400 payment. Work out everything the caller was given, take all of it back in the right order (a password reset alone doesn't stop a TAP), and stop the money. | ✅ Playable |
| 8 | **Device code phishing.** A meeting invite asked staff to "verify their device" by entering a code on the real sign-in page; two people did, approving their own MFA and handing the attacker their tokens. The sign-ins look clean apart from the authentication protocol. Find every victim, follow the tokens and the device the attacker registered, and turn on the device code block that sat in report-only, without breaking the documented exception. | ✅ Playable |
| 9 | **Leaver account abuse.** An employee who left in October was never disabled, and his account just downloaded 412 customer contracts from his home area, with MFA on his own phone. Compare HR leave dates with account state, contain in Microsoft's order (disable, revoke, devices), remove lingering access, find the other leaver nobody noticed, and leave alone the people who only look inactive. | ✅ Playable |

## Architecture

Plain HTML, CSS and JavaScript ES modules: no framework, no build step and no runtime dependencies. The engine and grader have no DOM dependency, so the unit tests drive exactly the same code as the browser.

```mermaid
flowchart LR
  subgraph Scenario["/scenarios (data)"]
    S1[seed: users, groups, CA policies,<br/>sign-ins, audits, tickets, chat]
    S2[timeline: scheduled and<br/>action-triggered events]
    S3[answer key: required actions,<br/>order rules, critical fails,<br/>planted errors, decoys, model answer]
  end

  subgraph Engine["/src/engine"]
    L[loader<br/>validate + clone] --> W[(world state)]
    T[timeline<br/>sim clock, speed, skip] -->|events| W
    D[dispatch] -->|action handlers| W
    D --> AL[(action log<br/>timestamped, with targets)]
    AL -->|triggers| T
  end

  subgraph Apps["/src/apps"]
    ID[Identity console]
    TK[Tickets]
    CH[Chat]
    CR[Code review]
  end

  subgraph Grader["/src/grader"]
    R[rule checks<br/>required, order, critical, deductions]
    N[findings<br/>planted errors caught,<br/>false positives, decoys]
  end

  S1 & S2 --> L
  Apps -- "select.* (read copies)" --> W
  Apps -- "dispatch(type, payload)" --> D
  AL --> R
  S3 --> R & N
  R & N --> RES[Results screen]
```

- **Engine** (`src/engine`): `createEngine(scenario)` owns world state, the sim clock and the action log. Apps read through copy-returning selectors and write only through `dispatch(type, payload)`. Every action, including investigative views such as opening a sign-in, is logged with its sim timestamp and target. Because the engine is deterministic, saved progress (`persist.js`) is just that log: resuming replays it against a fresh engine.
- **Apps** (`src/apps`): Identity console, Tickets, Chat and Code review. They are original, generic UIs and never touch state directly.
- **Grader** (`src/grader`): pure, deterministic functions over the action log, combined into one structured result object. Rule checks score the response actions; the findings module scores the planted errors you flagged (`finding.flag` actions), with penalties for false positives and decoys. No network, no AI.
- **Graph-shaped data.** Identity records follow Microsoft Graph resource shapes and field names (`signIn.status.errorCode`, `riskLevelDuringSignIn`, `location`, `deviceDetail`, `appliedConditionalAccessPolicies`, `authenticationDetails`, `conditionalAccessPolicy.conditions.users.excludeGroups`, `directoryAudit.targetResources[].modifiedProperties`, authentication method `@odata.type`s, `servicePrincipal.verifiedPublisher`, `oAuth2PermissionGrant.consentType`/`scope`, `authorizationPolicy` permission grant policies, `riskDetection.riskEventType`/`detectionTimingType`, `riskyUser.riskState`, `device.trustType`, and role assignments and PIM eligibilities shaped like `unifiedRoleAssignment` and `unifiedRoleEligibilitySchedule`), so what you practice carries over to real tooling.

```
index.html            app shell
src/engine/           loader, state, actions, timeline, action log, matchers, events, persist
src/apps/             identity/, tickets/, chat/, codereview/, findings.js
src/grader/           rules.js, findings.js, grader.js
src/results/          results screen
src/ui/               DOM helper, shared components, formatting, keyboard shortcuts
scenarios/            index.js (registry) + one module per scenario, lib/ (shared helpers)
tests/                node:test suites: engine, grader per scenario, attacker retries, saved progress, shortcuts
docs/                 SCENARIO_AUTHORING.md, screenshots/, demo.png
tools/serve.mjs       zero-dependency local server
tools/e2e/            headless-browser playtests, one module per scenario (DevTools protocol, no dependencies)
tools/demo/           README demo recorder, screenshot capture, APNG assembler
```

## Add a scenario

Scenarios are data. Adding one requires **no engine changes**:

1. Create `scenarios/<your-id>.js` exporting a default object with `seed`, `timeline` and `answerKey` (copy `mfa-fatigue.js` as a starting point).
2. Register it in `scenarios/index.js`.
3. Add a test that plays a perfect run and a failing run through `tests/helpers.js`'s `play()`.

The full schema, the action vocabulary, matcher syntax and an annotated example are in **[docs/SCENARIO_AUTHORING.md](docs/SCENARIO_AUTHORING.md)**.

## Roadmap

- [x] Engine, identity console, tickets, chat, code review, grader, results
- [x] Scenario 1: MFA fatigue → compromised account
- [x] Scenario 2: OAuth consent phishing (enterprise apps, delegated permission grants, user consent settings)
- [x] Scenario 3: token theft / impossible travel (risk detections, risky users, device persistence, alert triage)
- [x] Scenario 4: privilege escalation (directory roles, PIM eligibility, backdoor admin, CA policy tampering)
- [x] Scenario 5: password spray (pattern analysis across many accounts, validated passwords, stale MFA exclusions)
- [x] Scenario 6: app credential backdoor (app registrations, client secrets and certificates, application permissions, service principal sign-ins)
- [x] Scenario 7: help desk social engineering (Temporary Access Pass, security info changes, service desk process, payment fraud)
- [x] Scenario 8: device code phishing (authentication protocol, Conditional Access authentication flows, report-only policies, device registration)
- [x] Scenario 9: leaver account abuse (employee leave dates, last sign-in activity, stale-account views, offboarding)
- [x] Grading by planted errors caught (flag the evidence), replacing keyword-graded notes
- [x] Keyboard shortcuts
- [x] Saved progress (resume a scenario after a reload)
- [x] Demo animation (generated with `npm run demo`)

## Disclaimer

IR Simulator Dojo is an independent, open-source educational project. It is **not affiliated with, endorsed by, or sponsored by** Microsoft, Atlassian, Slack, GitHub or any other vendor. The tools in the simulator are original, generic interfaces "inspired by" common admin, ticketing, chat and code-review products; no vendor logos or UI assets are used. Product and service names that appear in simulated log data (for example, application names in sign-in records) are used only to describe what the data represents, and belong to their respective owners.

**Accuracy of simulated log data.** Audit activity names (for example "User registered security info", "Update StsRefreshTokenValidFrom Timestamp", "Update Conditional Access policy", "ConfirmAccountCompromised"), Identity Protection risk event types (`unlikelyTravel`, `anomalousToken`, `unfamiliarFeatures`), user-consent policy IDs and the AADSTS50057 / AADSTS50126 error texts were checked against Microsoft Learn in December 2026. Two kinds of strings are modeled on real logs but could not be confirmed there: the AADSTS500121 failure reason, and the exact "Result detail" wording in sign-in authentication details (Microsoft's reporting docs list shorter forms such as "user declined the authentication"). Microsoft changes these lists over time, so check the live documentation before quoting exact strings.

**Everything is fictional:** the company (Kestrel Ridge Logistics), people, tenant, devices and identifiers. All IP addresses come from the documentation ranges reserved by RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and the domain uses the reserved `.example` TLD. The scenarios and model answers are training material, not professional advice for a real incident.

## License

[MIT](LICENSE)
