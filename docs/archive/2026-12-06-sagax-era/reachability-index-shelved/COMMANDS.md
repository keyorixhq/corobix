# CLI surface

## Design rules

**A CLI, not a folder of artifacts.** Generated `.md` and `.json` files still
have to be *read into context* to be useful — that moves tokens from grep to
file-reads rather than eliminating them. A command returns twenty lines. The
index is an implementation detail that stays on disk.

**Terse text by default; `--json` for machines.** JSON is token-*expensive* —
braces, quotes, and repeated key names can double the cost of the same
information. Every command supports `--json` so a future human-facing renderer
is a renderer over the same output rather than a second implementation. That
flag is the entire cost of keeping the door open.

**Deterministic output.** Sorted node order, no timestamps, stable path
selection when several paths of equal length exist. This matters more than it
sounds: non-deterministic output destroys prompt caching and makes it impossible
to tell whether a changed answer reflects changed code or changed traversal
order. Humans do not care; agents and diffs care a lot.

**Never emit graph dumps.** A `.dot` file for a real service is tens of
thousands of lines and must never touch a context window.

## Commands

### `sagax index`

Build or rebuild the index. Everything else assumes it has run.

```
sagax index [--algo=vta|rta] [--config=sagax.yaml]
```

Writes `.sagax/index.db`. Gitignored. Reports node/edge counts and any packages
that failed to load — load failures are silent false negatives and must be loud.

### `sagax entrypoints`

Inventory of externally reachable entrypoints from the runtime dumper.

```
sagax entrypoints [--kind=http|grpc|ws|job|cron] [--unauthenticated]
```

```
POST   /v1/projects/{id}/export      api/routes.go:88    RequireSession → CheckProjectMember
GET    /v1/health                    api/routes.go:31    (none)
grpc   projects.v1.ExportService/CreateExport   grpc/export.go:24   UnaryAuth
```

`--unauthenticated` is the attack-surface question: everything with no authn
guard on the chain.

### `sagax paths <from> <to>`

Shortest paths between two functions. The reachability question.

```
sagax paths handlers.CreateExport 'os/exec.Command' [--max=3] [--via=<func>]
```

```
handlers.CreateExport      api/export.go:42
→ ExportService.Create     service/export.go:118
→ renderTemplate           service/render.go:64
→ os/exec.Command          [SINK]
```

`--via` filters to paths passing through a given function — useful for asking
"is there a path that does *not* go through the guard?" when combined with
`--not-via`.

### `sagax callers <sink>`

Reverse reachability. Better default direction than forward-from-entrypoint:
sinks are few and enumerable, entrypoints are many.

```
sagax callers db.ExecuteRaw [--from-entrypoints] [--depth=5]
```

`--from-entrypoints` intersects the transitive caller set with the entrypoint
table, giving the 5–15 node subgraph that matters instead of a hairball.

### `sagax guards <entrypoint>`

The guard set on all paths from an entrypoint. Distinguishes authentication
from authorization — "the user is authenticated" and "the user may access this
specific tenant/object" are separate conditions and must never be collapsed.

```
sagax guards 'POST /v1/projects/{id}/export'
```

```
authn  RequireSession           middleware/auth.go:34    [all paths]
authz  CheckProjectMember       authz/project.go:23      [all paths]
authz  CheckTenant              authz/tenant.go:19       [2 of 3 paths]  ← partial
```

Partial coverage is the interesting output: a guard present on some paths but
not all is a bypass candidate.

### `sagax outliers`

**The command that finds bugs.** Groups entrypoints by shape and reports the
minority that diverge.

```
sagax outliers [--min-cluster=5] [--dimension=guards|sinks|shape]
```

```
cluster: http → service → repo, sink=sql        212 members
  209 pass through authz.CheckTenant
  3 do not:
    GET  /v1/exports/{id}/download     api/export.go:203
    POST /v1/projects/{id}/duplicate   api/project.go:91
    grpc reports.v1.Reports/GetRaw     grpc/reports.go:47
```

Real backends have ~200 handlers and about six path shapes. The finding is not
the representative you review deeply — it is the exceptions. This infers the
intended invariant from what the codebase already does, then reports violations,
without anyone specifying the rule. It is awkward to express in Semgrep or
CodeQL, both of which want the rule stated up front.

Generalises past authorization: audit logging, rate limiting, context
propagation, transaction wrapping. Any convention held in 95% of cases where the
5% is a bug.

### `sagax blast-radius <guard>`

Counterfactual: what becomes reachable if this guard fails open? Reverse
reachability from the guard, intersected with sinks.

```
sagax blast-radius authz.CheckProjectMember
```

```
authz.CheckProjectMember    authz/project.go:45
  guards 34 entrypoints
  if bypassed, newly reachable:
    12 sql sinks
    4 storage sinks
    1 exec sink        service/report.go:88
```

Ranks guards by how load-bearing they are. Tells you where to spend deep review.

### `sagax diff <rev> <rev>`

Attack-surface delta. Nearly free once `entrypoints` exists — index at two
revisions, diff the guard sets.

```
sagax diff HEAD~10 HEAD
```

```
+ grpc billing.v1.Billing/StreamInvoices   grpc/billing.go:45   authn=UnaryAuth authz=NONE
~ POST /v1/admin/users                     authz: RequireAdminRole → (none)
```

Most valuable in CI, which is deliberately out of scope. Run it locally before a
review session. Revisit CI only if it earns it.

### `sagax plan`

Emit a dispatch plan: an ordered list of review tasks with scope, priority, and
precomputed context. Consumed by whatever spawns review agents.

```
sagax plan [--budget=N] [--slice] [--json]
```

The point is that **the dispatch layer does no reasoning**. A bash loop over
`plan.json` spawns subagents; no LLM decides what to review, so no orchestrator
context accumulates and no cache_read compounds across dispatches.

```json
{
  "tasks": [
    {
      "id": "t-004",
      "priority": 8.5,
      "scope": {
        "primary": "server/http/handlers",
        "included": [
          "internal/storage/store/projects.go:120-190",
          "internal/authz/project.go:1-80"
        ]
      },
      "entrypoints": [
        {
          "route": "POST /v1/projects/{id}/export",
          "func": "handlers.CreateExport",
          "file": "server/http/handlers/export.go:88",
          "authn": ["RequireSession"],
          "authz": ["CheckProjectMember"],
          "sinks": ["sql", "storage"]
        }
      ],
      "cross_module_paths": ["p-017", "p-018"],
      "flags": ["authz_partial_coverage"],
      "est_tokens": 14000
    }
  ]
}
```

`--slice` is the important flag. Without it, tasks are scoped to a module —
the same partitioning as the 68-agent baseline, with its cross-module blind
spot. With it, each task's scope includes the specific external file ranges its
entrypoints actually reach, so a reviewer can follow a complete path from
handler to sink without leaving its assignment.

That turns the 199 diffuse external files from ad-hoc discoveries into declared
scope, and closes the cross-module gap structurally rather than requiring a
separate pass.

`--budget=N` caps task count, dropping lowest-priority tasks first. Priority is
computed from explainable components only (see D10): public reachability,
missing or partial authz, sink severity, HTTP/gRPC guard mismatch,
cross-module span. Each task carries the score breakdown so a reviewer can see
why it ranked where it did.

**Scope limit — sagax emits the plan, something else runs it.** Executing the
plan means retries, concurrency limits, progress tracking, resumption: a
workflow engine, and exactly the scope creep the anti-goals exist to prevent.

### Naming note

`outliers` is named for its output, not its mechanism. If it turns out to be the
command that matters, its name should say what it finds — not "clusters", which
describes the algorithm.
