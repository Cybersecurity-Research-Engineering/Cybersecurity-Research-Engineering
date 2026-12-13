# Workflow Authorization Engine — Product Specification

**Codename:** AuthPath  
**Status:** Research specification; implementation not yet started here  
**Initial posture:** Deterministic, model-based, local-first and safe by default

## Mission
Model and verify authorization decisions across complete application workflows rather than testing endpoints in isolation. This product consolidates AuthPath, WebLogicProbe, AgentBoundary and AccessTest.

The engine evaluates whether actors retain only intended authority as workflow state, resources, sessions, delegated identities and tool permissions change. The core must work without an LLM. Optional AI explanation may summarize deterministic results only and must cite their evidence.

## Core concepts
- Actor: human user, service account, workload identity or AI agent.
- Session context: opaque identity/session attributes; never raw credentials or tokens.
- Resource: object/service with owner, tenant and classification.
- Action: operation requested against a resource.
- Permission: capability granted by explicit policy.
- Workflow: ordered or branching sequence of states and transitions.
- Transition: state change guarded by preconditions and authorization rules.
- Delegation: bounded transfer of authority.
- Policy: versioned rules defining allowed and denied operations.
- Trace: ordered supplied or safely observed events.
- Invariant: property that must hold across reachable workflow states.

## Primary workflows
1. Import a versioned workflow model, identity map, resource model and policy set.
2. Validate identifiers, references, graph bounds and policy syntax.
3. Build a deterministic state-transition model.
4. Evaluate allowed and denied actions at every transition.
5. Generate positive and negative test cases from explicit invariants.
6. Analyze supplied traces or synthetic fixtures against the model.
7. Detect policy inconsistencies, missing checks, cross-tenant access and invalid delegation.
8. Produce reproducible traces explaining expected/observed decisions, violated invariants and evidence.
9. Re-run the corpus after application or policy changes to detect regressions.

## Functional requirements

### Workflow model
- Represent states, actions, transitions, guards, resources and actor context.
- Support linear, branching and bounded cyclic workflows.
- Require maximum state count, transition count, depth and analysis budget.
- Reject dangling references, duplicate IDs and ambiguous transitions.
- Preserve model version and provenance.
- Deterministic traversal and stable result ordering.

### Authorization policy evaluation
- Deny-by-default.
- Support role-, attribute- and relationship-based policy inputs through a small explicit policy interface.
- Evaluate subject, action, resource, tenant, environment and context.
- Distinguish allow, deny, indeterminate and not-evaluated.
- Preserve policy version and decision explanation.
- Define deny precedence and conflict semantics explicitly.
- Missing context must never be treated as permission.

### Workflow invariants and business logic
- Define invariants for resource ownership, tenant isolation, approval-before-release, separation of duties, state eligibility and one-time operations.
- Check invariants across bounded reachable states.
- Detect operations reachable without required authorization or approval.
- Constrained reviewed expression format only; no arbitrary code execution.
- Report minimal counterexample traces for violations.

### Identity and delegation
- Distinguish human, service and workload identities.
- Delegation edges include issuer, recipient, permitted actions, resource scope, validity interval and revocation state.
- Detect delegated authority exceeding issuer authority or surviving revocation.
- Model session expiry and permission changes.
- Never collect or use passwords, API keys, cookies or authentication tokens.

### AI-agent authorization
- Represent agents as actors with explicit tool capabilities and data-access scope.
- Evaluate tool calls against the same policy engine.
- Test approval, allowlists, delegation, memory/data boundaries and revocation.
- Treat execution traces as untrusted observations.
- Use synthetic prompt-injection scenarios in controlled harnesses.
- Do not infer a real action from a prompt string unless the trace establishes it.

### API and application assessment
- Optional OpenAPI import for endpoint, operation and schema references.
- Map API operations to workflow actions/resources.
- Compare declared security requirements with supplied runtime traces or controlled test results.
- Model object-level and function-level authorization separately.
- Cross-user/tenant tests use dedicated test identities in an explicitly authorized environment.
- Keep static contract analysis distinct from runtime verification.

### Test generation and replay
- Generate bounded positive/negative cases from policies and invariants.
- Cover missing identity context, wrong owner/tenant, expired session, revoked delegation, skipped approval and invalid transition.
- Preserve seeds, model/policy versions and case IDs.
- Replay supplied traces offline by default.
- Live adapters require explicit AuthorizationScope, target and identity allowlists, deny lists, request budgets, DNS/IP and redirect revalidation, audit logs and human approval.
- Never obtain or reuse unauthorized credentials.

### Reporting and integrations
- Emit versioned findings with confidence, severity, model/policy versions and exact counterexample traces.
- Attach evidence references without secrets or raw tokens.
- Export JSON and Markdown.
- Integrate with Core Security SDK, Security-Schemas, Evidence & Assurance Platform and APIContractAudit.
- A finding never authorizes another tool to act.

## Initial CLI proposal
- authpath validate <model>
- authpath analyze <model> --policy <policy>
- authpath testgen <model> --policy <policy>
- authpath replay <model> --trace <trace-file>
- authpath explain <finding-id> --report <report-file>
- authpath diff <old-model> <new-model>

Names/flags are provisional.

## Core data model
- Actor: id, actor type, attributes, tenant reference and provenance.
- Resource: id, type, owner, tenant and attributes.
- Action: id, resource type, operation and sensitivity.
- Permission: subject/action/resource selectors, conditions and effect.
- Delegation: issuer, delegate, permitted actions, resource scope, validity and revocation.
- WorkflowModel: versioned states, transitions, actors, resources, invariants and provenance.
- PolicySet: versioned rules, conflict semantics and default effect.
- TraceEvent: actor, action, resource, workflow state, supplied context, timestamp and evidence reference.
- Decision: result, matched rules, missing context and policy version.
- Counterexample: invariant, ordered trace, expected/observed decisions and limitations.

Identifiers are opaque. Timestamps are timezone-aware RFC 3339. Raw secrets and authentication material are prohibited.

## Non-functional requirements
- Python 3.11+ reference implementation initially.
- Pure deterministic core; no mandatory network, cloud account or LLM.
- Strict bounded parsing and explicit resource budgets.
- Stable outputs for identical models, policies and traces.
- Non-root operation.
- Unit, property-based, integration and adversarial-input tests.
- Distinguish model-derived possibility from observed runtime behavior.
- Portable versioned JSON model format.

## Security and trust model
Threats include malicious model files, graph-explosion inputs, policy ambiguity, forged traces, stale identity snapshots, incorrect actor/resource mapping, unsafe active probes and misleading AI explanations.

Treat models/traces as untrusted. Bound graph size, expansion, depth and generated test count. Fail closed on missing/ambiguous context. Keep core deterministic and AI-independent. Candidate paths are not proof of compromise. Live testing requires explicit scope and human approval. No credential theft, stealth, persistence, destructive exploitation or unauthorized access. Record provenance and limitations.

## MVP acceptance criteria
1. Parse/validate versioned workflow model and policy.
2. Reject malformed references, duplicate IDs, ambiguous rules and over-budget graphs.
3. Evaluate deterministic allow/deny/indeterminate decisions with rule traces.
4. Verify tenant isolation, resource ownership and approval-before-transition.
5. Model bounded delegation, expiry and revocation.
6. Generate positive/negative tests from invariants.
7. Replay offline traces and produce minimal counterexamples.
8. Support synthetic AI-agent tool-call traces without an LLM.
9. Emit shared Finding/Evidence references without secrets.
10. Pass Python 3.11–3.13 CI, non-root and adversarial-input tests.
11. Include threat model, example models and explicit limitations.

## Research and novelty validation
Potential contribution: deterministic verification of authorization invariants across multi-step workflows, delegated identities and AI-agent tool execution, with reproducible counterexample traces. This is a hypothesis, not a first-of-kind claim. Compare against authorization testing frameworks, policy engines, model checking, API security testing, identity governance and AI-agent security evaluation. Benchmark missed violations, false positives, analysis bounds and reproducibility.

## Out of scope for MVP
Credential harvesting, password guessing, token extraction, stealth, persistence, evasion, destructive exploitation, unbounded live testing, automatic production policy changes, arbitrary code execution, mandatory LLM reasoning or claims that static paths prove real-world exploitability.
