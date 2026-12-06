# Architecture

## Stack

Go, and not by preference — by constraint. The core dependency is
`golang.org/x/tools/go/ssa` plus `go/callgraph/vta`, which exist only as Go
libraries. Any other host language means either reimplementing SSA construction
and VTA (a research project) or shelling out to a Go helper and parsing its
output, at which point Go was written anyway with a worse seam in the middle.

Secondary benefits: a single static binary with no runtime, and the tool being
in the same language as the code it analyses.

**No Python.** Every proposal in the source discussions reached for
`python3 scripts/generate-*.py`. A Go binary plus a folder of Python scripts
means a venv, a requirements file, and version drift, on a tool whose entire
pitch is that it is one command. Anything a script would do is a subcommand.

## Dependencies

| Package | Purpose |
|---|---|
| `golang.org/x/tools/go/packages` | Load and type-check target modules |
| `golang.org/x/tools/go/ssa` | Build SSA form |
| `golang.org/x/tools/go/callgraph/vta` | Call graph construction |
| `modernc.org/sqlite` | Index storage, pure Go, no cgo |
| `flag` (stdlib) | CLI. Add cobra only if subcommand count makes it annoying |

VTA is more precise than RTA and is what `govulncheck` uses internally. RTA
remains available as a faster fallback via `--algo=rta`.

## Pipeline

```
target repo
  │
  ├─ sagax.yaml ──────────────┐  (guards, sinks, entrypoints, modules)
  │                           │
  ├─ go/packages ─→ go/ssa ─→ vta ─→ call graph
  │                                    │
  ├─ runtime route dumper ────────────┤  (chi.Walk / GetServiceInfo)
  │                                    ▼
  └────────────────────────→  .sagax/index.db  (SQLite)
                                       │
                                       ▼
                              query subcommands
```

## Index storage: SQLite, not gob

The instinct is to cache the graph as gob and write a traversal function per
command. SQLite is the better choice because of what the highest-value query
actually is:

> group entrypoints by guard set, count members, show groups with outliers

That is a `GROUP BY`. So is most of what `outliers` and `guards` need. And
`paths` is a recursive CTE, which SQLite supports natively.

Benefits:
- Relational queries without hand-written traversal code
- Ad-hoc exploration with the `sqlite3` CLI for questions with no subcommand
- Survives schema evolution better than gob

Cost: deep recursive path queries are slower in SQL than in-memory BFS. Mitigate
by loading edges into memory for `paths` specifically, leaving everything else
in SQL. Measure before optimising — on a mid-size codebase it may not matter.

## Schema sketch

```sql
CREATE TABLE funcs (
  id        INTEGER PRIMARY KEY,
  pkg       TEXT NOT NULL,
  name      TEXT NOT NULL,      -- fully qualified
  file      TEXT NOT NULL,
  line      INTEGER NOT NULL,
  is_test   INTEGER NOT NULL DEFAULT 0,
  is_gen    INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX funcs_name ON funcs(name);

CREATE TABLE edges (
  caller_id INTEGER NOT NULL REFERENCES funcs(id),
  callee_id INTEGER NOT NULL REFERENCES funcs(id),
  site_file TEXT,
  site_line INTEGER,
  PRIMARY KEY (caller_id, callee_id, site_line)
);
CREATE INDEX edges_callee ON edges(callee_id);   -- reverse reachability

CREATE TABLE entrypoints (
  id         INTEGER PRIMARY KEY,
  kind       TEXT NOT NULL,      -- http | grpc_unary | grpc_stream | ws | job | cron | cli
  transport  TEXT,
  route      TEXT,               -- "POST /v1/projects/{id}/export"
  service    TEXT,               -- "projects.v1.ExportService/CreateExport"
  func_id    INTEGER REFERENCES funcs(id),
  source     TEXT NOT NULL       -- runtime | static  (provenance matters)
);

CREATE TABLE middleware (
  entrypoint_id INTEGER NOT NULL REFERENCES entrypoints(id),
  position      INTEGER NOT NULL,
  func_id       INTEGER NOT NULL REFERENCES funcs(id),
  PRIMARY KEY (entrypoint_id, position)
);

CREATE TABLE tags (               -- classification from sagax.yaml
  func_id  INTEGER NOT NULL REFERENCES funcs(id),
  kind     TEXT NOT NULL,         -- guard_authn | guard_authz | sink
  category TEXT,                  -- sql | ssrf | fs | exec | storage | redirect
  PRIMARY KEY (func_id, kind, category)
);

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
```

`entrypoints.source` exists because runtime-dumped routes and statically-guessed
routes have very different trust levels, and a reviewer must be able to tell
which they are looking at.

## Configuration

Almost all the *value* of the tool is project-specific knowledge: which
functions are guards, which are sinks, which packages are entrypoints. None of
it generalises. What generalises is the machinery. So the engine is generic and
reads a `sagax.yaml` from the target repo:

```yaml
modules:
  - ./api
  - ./worker

entrypoints:
  packages: [./cmd/api, ./cmd/worker]
  route_dumper: ./cmd/routedump      # optional; see below

guards:
  authn: [auth.RequireSession, interceptors.UnaryAuth]
  authz: [authz.CheckProjectMember, authz.CheckTenant, authz.RequireRole]

sinks:
  sql:     [db.ExecuteRaw, db.RawQuery]
  ssrf:    [httpclient.FetchURL]
  fs:      [os.OpenFile, archive.Extract]
  exec:    [os/exec.Command]
  storage: [storage.WriteObject]

exclude:
  - "**/*_test.go"
  - "**/mock_*.go"
  - "**/*.pb.go"
```

Writing these as config from day one is what makes eventual extraction into a
standalone tool mechanical rather than a rewrite.

## Route extraction: runtime, not AST

Static extraction of routes and middleware chains is the obvious approach and
the wrong one. Middleware nesting — `r.Group(func(r chi.Router){ r.Use(...) })` —
is painful to reconstruct statically, and getting it subtly wrong is worse than
not having it at all, because a security tool that silently reports the wrong
guard set is actively harmful.

Instead: a tiny program in the target repo that builds the *real* router and
dumps it.

- chi: `chi.Walk()` gives every route with its full handler chain
- gin: `router.Routes()`
- echo: `e.Routes()`
- gRPC: `grpc.Server.GetServiceInfo()`, plus `buf build -o descriptor.binpb`
  for services, methods, streaming modes, and request types

Cheaper to build *and* more accurate, because it reflects actual wiring rather
than our reading of it. The dumper lives in the target repo (it must import the
real router construction); sagax defines the output format and shells out to it.

Static extraction stays as a fallback for repos without a dumper, tagged
`source=static` in the index so its lower trust is visible.

## Who consumes the output

Measured from the 68-module baseline (see EXPERIMENT.md), not assumed.

**Per-agent scoped queries, not a shared prelude.** The intuition was that a
handful of files would dominate external reads, so the orchestrator could
precompute one shared context block and inject it into every subagent. The data
falsifies this: 199 distinct external files were read, and the most-read
(`server/http/router.go`) appeared in only 10 of 68 agents. External context
needs are **diffuse and agent-specific**.

So the design is the opposite: each reviewer queries the index for its own
scope. `sagax guards <its-own-entrypoint>` returns that agent's guard chain in
~200 tokens; a static bundle covering all 199 files would cost more than it
saves and be mostly irrelevant to any given agent.

The exception is `outliers`, which is inherently global — it compares
entrypoints against each other and must run once, above the partitioning, to
decide what is worth reviewing at all. That one belongs to the orchestrator.

**Nothing to optimise inside the module.** Re-read ratio in the baseline was
1.088 — agents read their target once, with no thrashing. Per-module
partitioning already eliminated within-module navigation waste. Sagax's entire
addressable value is the ~38.7% of read bytes that came from outside the module
under review. Features aimed at making in-module review cheaper are ruled out by
this measurement.

**Cost model.** 95.5% of baseline input tokens were cache reads, billed at
roughly a tenth of fresh input. Content entering context early is re-billed on
every subsequent turn, so removing it saves on a turn multiplier rather than
once. Optimise for bytes that enter context early and persist, not for total
bytes touched.

## Known hazards

**Multi-module loading.** The Go backend spans two modules. `go/packages` will
not load across module boundaries without a `go.work`. A call graph that stops
at the module edge silently reports "no path exists" for the most interesting
flows — the worst possible failure mode for a security tool. Either require a
workspace file or index per-module and stitch the graph. Decide in Phase 0;
retrofitting is painful.

**Memory.** Full SSA for a whole program is heavy — expect gigabytes on a large
module, and VTA needs `ssa.InstantiateGenerics`. Acceptable for a one-shot index
build; it is the main argument for indexing once and querying many times.

**Toolchain coupling.** `go/packages` needs to roughly match the toolchain that
built the target code. Pin the Go version in `go.mod` and expect to bump it on
target upgrades.

**Reflection and dynamic dispatch.** VTA does not resolve everything. Reflection,
`interface{}` round-trips through containers, and code-generated dispatch can
produce missing edges. Missing edges mean false negatives. Never present absence
of a path as evidence of safety.

## Frontend

The TypeScript/React side is delegated to Semgrep, not analysed natively.
Cross-language taint from React to Go is not worth attempting; the HTTP/gRPC
boundary is documented explicitly instead. Sagax shells out to Semgrep and
consumes its JSON. No second stack.

Assume the browser is fully attacker-controlled. React route guards, hidden
buttons, and disabled controls are never authorization controls. Every endpoint
is assessed as directly callable.
