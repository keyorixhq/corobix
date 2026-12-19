# health: `--operators`

`crbx-fz health` changes a function with logic operators and counts the copies the harness catches. A target with no
comparison and no `if` (an accessor, a constructor, a function returning a closure, a short append/encode helper) gets
0 copies under the default operators, even with `--callee-depth`. `--operators` adds opt-in operators for those shapes.

```
crbx-fz health --target ID --operators all [--callee-depth N] [--max 20] [--json] DIR
```

## Operators

| name | change | default | where (engine/health) |
|---|---|---|---|
| `cond-negate` | `if c` -> `if !(c)` | yes | `mutate.go` `mutateDeclOps` |
| `cmp-flip` | `==` <-> `!=` (not on a whole `if` condition: that is the negation) | yes | `mutate.go` `mutateDeclOps` (`flip`) |
| `cmp-boundary` | `<` <-> `<=`, `>` <-> `>=` | yes | `mutate.go` `mutateDeclOps` (`boundary`) |
| `return-zero` | a non-error result -> the zero value of its type | no | `operators.go` `returnMutants`, `zeroText` |
| `return-error` | an `error` result -> `errors.New("crbx-fz health: mutant error")` | no | `operators.go` `returnMutants`, `sentinel` |
| `stmt-delete` | a call statement whose results are unused -> `{}` | no | `operators.go` `optInMutants`, `keepCall` |
| `arith` | `+` <-> `-`, `+=` <-> `-=`, `++` <-> `--` on non-constant integers | no | `operators.go` `optInMutants`, `integerPlaces` |

`--operators` takes a comma-separated list of these names, `default` (the first three) and `all`; an unknown name is a
usage error (exit 2). Without `--operators` the run uses the default three, and its copies and report are byte for byte
what they were before the flag existed. The cost operators (`--cost-mutants`, `cost.go`) are a separate family and are
not chosen by `--operators`.

## Equivalent-copy risk and what is skipped

A surviving copy is worth reading only when it is not equivalent. Each opt-in operator skips the patterns where it is
equivalent or meaningless by construction; the rest of the risk is left to the reader and to `survivor_class`.

- `return-zero`. Skipped: a returned expression that is already the zero value (`0`, `""`, `false`, `nil`, an empty
  composite literal of a type with no `nil`), a bare `return`, `return f()` of a multi-value call. Remaining risk: the
  returned value is zero on every input the program can reach (e.g. a counter that is never incremented), or the
  caller ignores it. Zero values: `0`/`""`/`false` for basic types, `nil` for pointers, slices, maps, channels,
  functions and interfaces, `*new(T)` otherwise.
- `return-error`. Only `error` results. Skipped: `return ..., err` directly under `if err != nil` (the sentinel is
  non-nil like `err`; only an oracle comparing the error value can tell them apart, which is nearly always equivalent
  for a fuzz oracle). The sentinel needs the `errors` package: it is imported under an alias on the package-clause line,
  so no line number moves; every copy is `go vet` clean (tested on the fixture). Remaining risk: a function whose error
  is always non-nil, or a caller that only checks `err != nil`.
- `stmt-delete`. Only an expression statement that is a call. Kept (never deleted): `panic`, `print`, `println`, calls
  on the packages `log`, `slog`, `klog`, `glog`, `fmt.Print*`, methods `Debug*`, `Info*`, `Warn*`, `Warning*`, `Trace*`,
  `Print*`, `Log*` (logging: equivalent for a value oracle), and `Lock`, `Unlock`, `RLock`, `RUnlock`, `Done`, `Wait`
  (removing them hangs or races rather than computing something else). Remaining risk: a call with an effect no output
  shows (a cache fill, a metric, a debug hook under another name).
- `arith`. Only operands the type checker proves to be non-constant integers (no string concatenation, no float, no
  constant expression). Skipped: the post statement of a `for` loop (`i++` -> `i--` runs away instead of computing a
  different value), an operand that is the literal `0` (`x + 0` == `x - 0`). The type check reads the package without
  its imports, under the host's build constraints; a place it cannot type is not changed. Remaining risk: arithmetic
  whose result is only used modulo something or compared for sign in a way both versions satisfy.

## Selection: which copies `--max` keeps

With `--operators` or an explicitly set `--callee-depth`, the copies are ordered and then cut:

1. the target's own copies, then callee copies by depth (1, 2, ...);
2. within a level, by file, then line, then column;
3. at one place, by operator in the table's order.

`--max N` keeps the first N (0 = all). A deeper `--callee-depth` only adds copies after the shallower ones, so when the
cap is reached within the shallower levels the picked copies do not change; a `--max` at or above the pool keeps every
copy. `--json` has a `selection` object (`order`, `operators`, `pool`, `max`, `selected`, `cut_by_max`), and the text a
line `selection: S of P copies (cut by --max: C), operators ...; order: ...`. Without both flags there is no `selection`
and the copies are spread evenly over the list as before (`--callees` alone included). The cost copies are always
spread.

A run where the chosen operators make no copy says so in `no_mutants_reason`, with ` (operators: ...)` appended.

Invariant: `engine/INVARIANTS.d/health-operators-default-unchanged.md`.
