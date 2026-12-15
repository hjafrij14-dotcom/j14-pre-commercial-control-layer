---
name: j14-helix-controls
description: |
  J14 Helix Control System · the integrated governance authority for every J14
  artefact, decision, agent, review, or release. INVOKE this skill BEFORE any
  session action that touches: J14 standards, artefacts (ERA, TSA, Blueprint,
  Playbook, Accelerator, Method, Template, SDK, Workbench, Maturity Diagnostic),
  QA reviews, agent library, Standards Registry, canonical sources, Constitution,
  Founder Principles, or any content marked applicable_standards. Also trigger
  on: "artifact quality", "AQP", "AQA", "Bar-100", "scorecard", "phase-split",
  "persona rubric", "materiality matrix", "canonical disclaimer", "governance
  review", "adversarial review", "helix controls", "STD-*", "Article XXVII",
  "P-01..P-36", "T-01..T-07", any Founder-ratification memo. Failure to invoke
  when a governance topic is in scope is a session-audit finding at close.
authority: STD-44 v1.0 (this skill's authority) · Founder-ratified Phase 0 decision #28 · Founder direction 2026-07-19 (Option D · integrated system architecture)
canonical_source: J14_WP1_EA_TOM_FINAL_PUBLICATION_v1_0.pdf (SHA d392fd6c..e5cf) · applied to J14 itself
pins_against: STANDARDS_REGISTRY_v4.3.yaml · every version below is the version the artefact declares in its own field, never its filename (§17)
pin_audit: 2026-09-01 · second L1 regression · STD-38/39/40/41/42/47 were pinned v1.0 against artefacts declaring v1.1 in both the JC and JE copies · STD-38 was missed on the first pass and caught by re-running the regression
governing_standards:
  # --- Core J14 Suite governance (Phase 0 · Founder-ratified 2026-07-18) ---
  - {id: J14-CONSTITUTION, version: v1.2, path: "00_Project_Governance/Foundation/J14_CONSTITUTION_v1_2.md", role: constitutional authority · Article XXVII Clauses A+B+C · Article XXV Cross-Project Scope · Article XXVIII Amendment}
  - {id: J14-FOUNDER-PRINCIPLES-REGISTER, version: v1.2, path: "00_Project_Governance/Foundation/J14_FOUNDER_PRINCIPLES_REGISTER_v1_0.md", role: P-01..P-36 · T-01..T-07}
  - {id: STD-32, version: v1.5, role: J14 Suite Canonical Definition}
  - {id: STD-33, version: v1.0, role: Citation Verification · §4 Canonical Anchor Fidelity}
  - {id: STD-34, version: v1.1, role: Canonical Version Locking · hash-anchor discipline · v1.1 adds §4.5 persona-subagent library hash-anchor · Founder ratification 2026-07-21}
  - {id: STD-35, version: v1.0, role: Content Authenticity}
  - {id: STD-36, version: v1.0, role: Cross-Registry ID Uniqueness}
  - {id: STD-37, version: v1.0, role: Independent Checker Agent}
  - {id: STD-38, version: v1.1, role: Internal AIE · living-ERA maintenance + pattern promotion · REPUBLISHED v1.1 · Sprint 15 Item 2 · Founder-directed 2026-07-22}
  - {id: STD-39, version: v1.1, role: Internal AOCC · anchors Article XXVII Clause C · v1.1 Article XXVIII amendment Founder 2026-07-22}
  - {id: STD-40, version: v1.1, role: Internal SG+CI · dependency map + blast radius · v1.1 Article XXVIII amendment Founder 2026-07-22}
  - {id: STD-41, version: v1.1, role: Internal CAE-Verifier · extends STD-37 · v1.1 Article XXVIII amendment Founder 2026-07-22}
  - {id: STD-42, version: v1.1, role: Fitness Function Catalog · per-artefact FF library · v1.1 Article XXVIII amendment Founder 2026-07-22}
  - {id: STD-43, version: v1.0, role: Session Operating · §7 Anchor Rename · §8 cross-mode}
  - {id: STD-44, version: v1.0, role: J14 Helix Controls · 12-step review protocol · this skill's authority}

  # --- Article XXVIII ratification batch · Founder 2026-07-21 ---
  - {id: STD-46, version: v1.0, path: "00_Project_Governance/Standards/J14-STD-46_CANONICAL_DISCLAIMER_SSOT_HIERARCHY_v1_0.md", role: Canonical Disclaimer SSoT Hierarchy · CJE-11 structural closure · authoritative source-of-truth for canonical disclaimer wording · Founder ratification 2026-07-21}
  - {id: STD-47, version: v1.1, path: "00_Project_Governance/Standards/agentic_qa/J14_MAKER_IDENTITY_DECLARATION_v1_1.md", role: Maker Identity Declaration · Weakness 3 Phase 1 · manifest-declared identity_hash · reviewer PC-<TAG>-070 precheck · Phase 2 cryptographic signature deferred · Founder ratification 2026-07-21 (base v1.0) · v1.1 amendment}
  - {id: STD-48, version: v1.1, path: "00_Project_Governance/Standards/agentic_qa/J14_SMALL_BUSINESS_PROPORTIONALITY_PROFILE_v1_1.md", role: Small-Business Proportionality Profile · two-axis (context × capability) · Codex P0/P1/P2/P3/E → J14 T1-T5 · P2 = Founder operating context · P3 = industry-vertical-cross-cutting framework artefacts (added v1.1) · §7.4 per-artefact schema (added v1.1) · Article XXVII Clause B invariants preserved · Founder ratification 2026-07-21 (base v1.0) + 2026-07-28 (v1.1 amendment · closes Codex Sprint 16-B P0-3)}
  - {id: STD-49, version: v1.0, path: "00_Project_Governance/Standards/agentic_qa/J14_AUTONOMOUS_AGENT_RUNTIME_CONTROLS_v1_0.md", role: Autonomous Agent Runtime Controls · closes 5 Codex international-standards gaps (transitive delegation · a2a auth · memory integrity · cross-platform revocation · secure tool discovery) · ISO/IEC TS 8200:2024 · ISO/IEC 42005:2025 · ETSI EN 304 223 · OWASP Agentic Top 10 · MITRE ATLAS · Founder ratification 2026-07-21}

  # --- Human Voice Standard (Founder-ratified 2026-08-07 · installed as account-level skill + framework STD-50) ---
  - {id: STD-50, version: v1.0, path: "00_Project_Governance/Standards/human_voice/", role: J14 Human Voice Standard · portable writing-quality governance for external / executive / advisory / public / client / thought-leadership prose · 100-point QA rubric · 95/100 release gate · AI_WRITING_PATTERN_BLACKLIST · FINAL_REWRITE_PROTOCOL · explicitly rejects AI-detector-evasion as a design goal · applies to prose only, NOT to code / tables / raw data / verbatim quotations / legal text that must stay verbatim · installed as account-level Claude Code skill at ~/.claude/skills/j14-human-voice-standard/ + canonical framework path here + mirror at ~/code/J14_helix_controls/Standards_governance/human_voice/ · Founder ratification 2026-08-07}

  # --- QA-Standards Package v1.3 (Founder-ratified 2026-07-21 · was v1.2 Founder-directed 2026-07-19) ---
  - {id: STD-ARTIFACT-QUALITY, version: v1.3, path: "00_Project_Governance/Standards/artifact_quality/J14_ARTIFACT_QUALITY_AND_ASSURANCE_STANDARD_v1_3.md", role: umbrella · 10 profiles · Bar-100 · v1.3 adds §5.3.1 Cross-Cutting Hard-Fail Catalog · Founder ratification 2026-07-21}
  - {id: STD-AGENTIC-ARTIFACT-QA, version: v1.3, path: "00_Project_Governance/Standards/agentic_qa/J14_AGENTIC_ARTIFACT_QA_AGENT_STANDARD_v1_3.md", role: 10 AQA-CLASS assurance agent shared standard · library-first gate · v1.3 adds Items 1/2/4 §§5.4-5.6 §6.2 · Founder ratification 2026-07-21}
  - {id: STD-QA-META-ASSURANCE, version: v1.3, path: "00_Project_Governance/Standards/agentic_qa/J14_QA_STANDARDS_META_ASSURANCE_STANDARD_v1_3.md", role: QA-of-QA · §5.1 phase-split scorecard (DESIGN 90 / RELEASE 10) · 10-mutation catalog · v1.3 adds §§6.2 7.5 aggregation-layer MUT-SELF-APPROVAL · Founder ratification 2026-07-21}
  - {id: STD-ARTIFACT-DERIVED-CRITERIA, version: v1.0, path: "00_Project_Governance/Standards/artifact_quality/J14_INDUSTRY_STANDARD_DERIVED_CRITERIA_CATALOG_v1_0.md", role: 200 industry-derived criteria (150 cross-cutting + 50 type-grammar)}

  # --- Governance instruments ---
  - {id: J14_ARTIFACT_QUALITY_PROFILE_REGISTER, inner_version: v1.2, path: "00_Project_Governance/Standards/artifact_quality/J14_ARTIFACT_QUALITY_PROFILE_REGISTER_v1_0.yaml", role: 10 AQP profile register}
  - {id: J14_ARTIFACT_PERSONA_MODULE_BINDING_REGISTER, inner_version: v1.2, path: "00_Project_Governance/Standards/agentic_qa/J14_ARTIFACT_PERSONA_MODULE_BINDING_REGISTER_v1_1.yaml", role: 75 class modules + 14 universal rubrics + materiality_matrix + coverage-set schema}
  - {id: canonical_disclaimers, inner_version: v1.0.1, path: "00_Project_Governance/Standards/agentic_qa/canonical_disclaimers.yaml", role: verbatim disclaimer anchors · DISCLAIMER-MACHINE-ADVISORY-v1 + DISCLAIMER-LEGAL-AGENT-v1 · CJE-11-A anchor}
  - {id: QA_PERSONA_REGISTRY, version: v1.0, path: "00_Project_Governance/Coordination/qa_personas/QA_PERSONA_REGISTRY_v1_0.md", role: 14 loadable persona rubrics · QA-A11Y v1.1 with tier overlay · QA-LEGAL v1.1 with canonical disclaimer}
  - {id: STANDARDS_REGISTRY_v4_0, version: "4.0", path: "00_Project_Governance/Standards/STANDARDS_REGISTRY_v4.0.yaml"}
  - {id: STANDARDS_REGISTRY_v4_1_POINT_RELEASE, version: "4.1-je-article-xxviii-2026-07-21", path: "00_Project_Governance/Standards/STANDARDS_REGISTRY_v4.1_POINT_RELEASE.yaml"}
  - {id: CANONICAL_SOURCES, version: "0.3.4", path: "07_White_Paper_Library/canonical/CANONICAL_SOURCES.yaml"}

  # --- Persona Agents (14 · promoted from rubrics to invokable subagents · Commit 2 of Option D) ---
  - {id: qa-arch, role: Principal Enterprise/Solution Architect persona-agent · TOGAF 10 · ISO/IEC/IEEE 42010:2022 · C4 · IEEE 42010}
  - {id: qa-code, role: Principal Software/Test Engineer persona-agent · ISO/IEC 25010:2023 · ISO/IEC/IEEE 29119}
  - {id: qa-sec, role: Principal Security/Privacy/Threat persona-agent · ISO/IEC 27001:2022 · NIST SSDF v1.1 · OWASP ASVS}
  - {id: qa-design, role: Principal UX/UI/UDX persona-agent · HCD ISO 9241-210:2019 · Atomic Design · W3C Design Tokens · Diagram Standard v2.3}
  - {id: qa-a11y, version: v1.1, role: Senior Accessibility Auditor persona-agent · WCAG 2.2 AA/AAA tier overlay · WAI-ARIA 1.2 · EN 301 549}
  - {id: qa-cx, role: Senior Customer Experience Reviewer persona-agent · ISO 10001-10004 · Forrester CX · NPS/CES/CSAT · Kalbach Journey Mapping}
  - {id: qa-sales, role: Senior Sales/Buyer/Claims Reviewer persona-agent · MEDDICC · Challenger · Value Selling · SPIN}
  - {id: qa-doc, role: Principal Documentation persona-agent · ISO/IEC/IEEE 26514 · content-type separation · executable procedures}
  - {id: qa-gov, role: Principal Governance/Canonical-Integrity persona-agent · STD-32 · STD-33 · STD-34 · STD-36}
  - {id: qa-data, role: Principal Data/Evidence/Provenance persona-agent · ISO/IEC 25012 · lineage · classification · integrity}
  - {id: qa-int, role: Principal Integration/Provenance persona-agent · hash-binding · schema evolution · idempotency}
  - {id: qa-legal, version: v1.1, role: Senior Agentic Legal Review Agent (lawyer-function) persona-agent · canonical_disclaimers.yaml DISCLAIMER-LEGAL-AGENT-v1 verbatim}
  - {id: qa-regcomp, role: Principal Regulatory Compliance persona-agent · vertical overlays · primary-authority citation · jurisdictional currency}
  - {id: qa-ai-ops, role: Principal AI/Model/Agent Operations persona-agent · NIST AI RMF 1.0 · NIST-AI-600-1 · ISO/IEC 42001 · OWASP LLM}

  # --- AQA-CLASS Assurance Agents (10 · Agent Library · orchestrate persona-agents per artefact class) ---
  - {id: AQA-ERA, lifecycle: IMPLEMENTATION_COMPLETE, build_version: v1.0-rc1, path: "07_Agent_Library/J14_Helix_Control_Agents/agents/AQA-ERA/"}
  - {id: AQA-TSA, lifecycle: PLANNED}
  - {id: AQA-BLUEPRINT, lifecycle: PLANNED}
  - {id: AQA-PLAYBOOK, lifecycle: PLANNED}
  - {id: AQA-ACCELERATOR, lifecycle: PLANNED}
  - {id: AQA-METHOD, lifecycle: PLANNED}
  - {id: AQA-TEMPLATE, lifecycle: PLANNED}
  - {id: AQA-SDK, lifecycle: PLANNED}
  - {id: AQA-WORKBENCH, lifecycle: PLANNED}
  - {id: AQA-MATURITY, lifecycle: PLANNED}
governing_principles:
  - J14_FOUNDER_PRINCIPLES_REGISTER v1.2 · 36 principles + 7 technical rules
  - P-27 · Permanent Fix · P-28 · Apply Fixes Not Deferrals · P-30 · 3-Layer Defense · P-35 · Consequences-Traceability · P-36 · Autonomous Execution
account: JE (Claude Engineering / Integration / Release · account-wide user skill)
account_role: Engineering + Integration + Release lead · cross-repo Steward build owner · Option D architecture author
mode_coverage: Code · Cowork · Chat
copyright: © 2026 J14 Consulting, Inc.
---

# J14 Helix Control System · Integrated Skill

## What this skill IS

This is the single integrated entry point to the J14 Helix Control System. It indexes every governance instrument, every persona-agent, every AQA-CLASS assurance agent, and every canonical source. It is the ONE skill that must be invoked before any session action that touches J14 governance content.

Per Founder direction 2026-07-19 (Option D · integrated system architecture):
1. **One integrated system, zero internal drift** — this skill is the single source-of-truth index; a cross-artefact validator (`scripts/validate_j14_integrated_system.py`) fails-closed on any drift between skill, persona-agents, AQA-CLASS agents, standards registry, canonical sources
2. **Skill + memory ensure everything meets the standards** — this skill loads at account level (`~/.claude/skills/`); CLAUDE.md at account + 2 project locations references this skill as always-active
3. **Minimize token usage** — this skill body is an INDEX (~200 lines); individual standards, persona-agents, and AQA-CLASS agents load LAZILY only when their scope is actually invoked
4. **Adversarial QA via AQA agents** — 10 AQA-CLASS agents orchestrate persona-agents per artefact class; each AQA-CLASS agent lives at `07_Agent_Library/J14_Helix_Control_Agents/agents/AQA-<CLASS>/`
5. **Each persona-agent built with standards embedded** — 14 persona-agents (qa-arch, qa-code, qa-sec, qa-design, qa-a11y, qa-cx, qa-sales, qa-doc, qa-gov, qa-data, qa-int, qa-legal, qa-regcomp, qa-ai-ops) live at `.claude/agents/` and carry their governing standards internally

## Invocation

Any of these trigger this skill:
- `/j14-helix-controls`
- "run j14 helix controls review"
- "helix controls review" / "governance review" / "compliance review"
- Any prompt matching the trigger-keyword set in the description frontmatter above (artifact quality, AQP, AQA, Bar-100, scorecard, phase-split, persona rubric, materiality matrix, canonical disclaimer, STD-*, Article XXVII, P-XX, T-XX, adversarial review, helix controls)

Auto-invocation: the description frontmatter is intentionally aggressive so the tool-router surfaces this skill on any governance-adjacent prompt.

## Session-level enforcement · P-36 Autonomous Execution

**Applies to every J14 session · not just skill invocation.** Formalizes P-36 for the JE account under Option D.

### 3-Stage discipline

**Stage 1 · Autonomous execution (default)** — every operational question consults the Helix Control System in this order:

1. Constitution v1.2 (Article XXVII Clauses A + B + C · Article XXV · Article XXVIII)
2. Standards Registry (v4.0 + v4.1 addendum · every STD-XX plus the QA-standards package v1.2)
3. Founder Principles Register v1.2 (P-01..P-36 · T-01..T-07)
4. Persona-agents + AQA-CLASS agents (14 + 10 = 24 agents when class/persona applies)
5. Stewards (`scripts/steward_*.py` + `scripts/verify-*` + `scripts/check_controls.py` + `scripts/validate_j14_integrated_system.py`)

If ANY resolves the question → **execute autonomously**. Cite the resolving Control in artefact frontmatter (`applicable_standards:` + `applicable_principles:`) and commit message.

**Stage 2 · Founder escalation (when Controls insufficient)** — escalate with P-29 Options-with-Recommendation Presentation Discipline. Frontmatter carries `founder_escalation: true` + `controls_gap_class:` + `impacted_prior_artefacts:` per P-35.

**Stage 3 · Permanent Controls addition (Founder response)** — Founder response becomes a PERMANENT addition (new Constitution clause · new Standard · new Principle · new Steward rule · Register point-release) applied same-session per P-28, following P-27 permanent fix + P-30 3-Layer Defense.

## Adversarial-review invocation pattern (principles 4 + 5)

When a J14 artefact requires QA review:

1. Identify artefact class (ERA / TSA / Blueprint / Playbook / Accelerator / Method / Template / SDK / Workbench / Maturity Diagnostic)
2. Invoke the matching AQA-CLASS agent (`AQA-ERA` for ERAs, `AQA-TSA` for TSAs, etc.)
3. The AQA-CLASS agent orchestrates:
   - Deterministic prechecks (per its `prechecks.yaml`)
   - Applicability pass across all 14 universal persona-agents (per materiality_matrix in binding register)
   - Blind persona passes across class-specific modules (each module delegates to persona-agents from `.claude/agents/`)
   - Universal-rubric scoring for `full_score` rubrics (per materiality_matrix)
   - Deterministic acceptance checks (class-specific)
   - Outcome exercises (representative + negative + recovery)
   - Cross-persona contradiction check
   - Hard-fail gate
   - Scoring + verdict
   - Emission per STD-AGENTIC-ARTIFACT-QA §7 verdict schema

Each persona-agent carries its governing standards embedded — it does NOT re-load standards from disk at invocation. The AQA-CLASS agent loads the persona-agent once; the persona-agent enforces its own standards against the artefact bytes.

## Anti-drift discipline

- Every SKILL revision + every persona-agent revision + every AQA-CLASS agent revision + every standards revision MUST trigger `scripts/validate_j14_integrated_system.py` at pre-commit
- Validator reads: this skill's `governing_standards:` list · each persona-agent's declared standards · each AQA-CLASS agent's `governing_standards:` list · Standards Registry · CANONICAL_SOURCES.yaml
- Any version mismatch across artefacts fails-closed
- Any missing binding fails-closed
- Any canonical-hash drift fails-closed
- Fixes applied via B-1 authorized-in-place revision pattern (per CJE-07 precedent)

## Score reference (as of 2026-07-19)

- **v1.2 QA-standards corpus · design layer:** 90/90 · RELEASED-AS-DESIGN-LAYER-100 (Founder-ratified phase-split · STD-QA-META-ASSURANCE v1.2 §5.1)
- **v1.2 QA-standards corpus · release layer:** 0/10 · BLOCKED_AGENT_LIBRARY_NOT_RELEASED
- **AQA-ERA:** IMPLEMENTATION_COMPLETE · v1.0-rc1 · release BLOCKED_NOT_EVALUATED (Workstream 3-8 pending)
- **9 remaining AQA-CLASS agents:** PLANNED (BLOCKED_NOT_BUILT)
- **`check_controls.py`:** PASS J14 HELIX CONTROLS PREFLIGHT (41 non-release-blocking warnings)
- **All four local validators:** PASS

## Open items (as of 2026-07-19)

- **CJE-07** · CLOSED (5 canonical hash mismatches resolved · Founder ruled B-1 all four + Constitution alias per CJE-HC-06 precedent)
- **CJE-08** · 10 agents BLOCKED_NOT_BUILT (AQA-ERA at IMPLEMENTATION_COMPLETE · 9 remain PLANNED)
- **CJE-09** · 100 evaluation-evidence artifacts missing (AQA-ERA has 10 schemas · other 90 not started)
- **CJE-10** · 26 canonical families PENDING_PHASE_0.5_C_RATIFICATION (Founder cadence)
- **CJE-11** · CLOSED (CJE-11-A ruled 2026-07-19)
- **RF-01..RF-12** · CLOSED
- **Item 4 phase-split** · CLOSED (B now ruled 2026-07-19)

## Push discipline (all sessions)

- Named-path staging only. Never `git add -A` or `git add .`.
- `git fetch origin <branch>` and `git pull --rebase origin <branch>` before every push.
- Never `--force`, `--force-with-lease`, `--no-verify`, or `-c commit.gpgsign=false` without explicit Founder direction.
- Additive-only for governance files.

## CI billing-exhaustion pattern

Since 2026-07-19, GitHub Actions billing is exhausted on the hjafrij14-dotcom org. All PR check runs fail within 3-5 seconds with HTTP 404 on job logs. Silent no-op posture: verify local validators pass, do not comment on the PR, do not retry pushes.

## URI-version stability pattern (STD-ARTIFACT-QUALITY §17)

Multiple governed files retain the v1_0 filename stem while carrying a higher inner `version:` value. Read the inner `version:` field for content version; never infer from filename.

## Constitution constraint (Founder direction 2026-07-19)

"I do not want any changes to the constitution." Any drift in Constitution SHA in `CANONICAL_SOURCES.yaml` is resolved manifest-only. Constitution file body remains untouched.

---

© 2026 J14 Consulting, Inc.
