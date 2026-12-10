// Harness sources only. They import go-toml internal packages, so they are compiled
// inside a copy of the module by ops/ai-harness-3/compile.sh, never from here.
module aiharness3/gotomlv2internal

go 1.26.0
