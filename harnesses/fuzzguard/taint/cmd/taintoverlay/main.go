// Command taintoverlay writes a `go build -overlay` file set that adds
// taint-sink hooks to the Go standard library of the installed toolchain.
//
// It copies a handful of GOROOT source files, inserts one guarded call at the
// top of each sink function (os.OpenFile, exec.Cmd.Start, net.Dialer.DialContext,
// database/sql queryDC, ...), and adds a tiny dependency-free std package,
// runtime/taintsink, that holds the hook variable. Because the hooks live in
// the standard library itself, every call site is covered, including those
// inside third-party dependencies and stdlib-internal funnels (os.ReadFile ->
// os.Open -> os.OpenFile), with no source rewriting of the target module.
//
// Usage:
//
//	taintoverlay -out DIR            # prints the go flags to use
//	go test -tags taintoverlay -overlay DIR/overlay.json -fuzz FuzzX ./...
//
// Every patch is an anchored insertion; if an anchor is missing in the
// installed Go version the command fails loudly rather than silently skipping a
// sink.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const sinkPkg = `// Package taintsink is added to the standard library by taintoverlay. It holds
// the hook that sink functions call; it must not import anything.
package taintsink

// Sink kinds.
const (
	Path     = 1
	Host     = 2
	Command  = 3
	Query    = 4
	Template = 5
	Log      = 6
	URL      = 7
)

// Hook is set once by the taint package before fuzzing starts.
var Hook func(kind int, op, s string)

func Str(kind int, op, s string) {
	if h := Hook; h != nil {
		h(kind, op, s)
	}
}

func Strs(kind int, op string, ss []string) {
	h := Hook
	if h == nil {
		return
	}
	for _, s := range ss {
		h(kind, op, s)
	}
}

func Any(kind int, op string, args []any) {
	h := Hook
	if h == nil {
		return
	}
	for _, a := range args {
		switch v := a.(type) {
		case string:
			h(kind, op, v)
		case []byte:
			h(kind, op, string(v))
		case error:
			h(kind, op, v.Error())
		}
	}
}
`

type patch struct {
	file   string // relative to GOROOT/src
	anchor string // line prefix after which the insert goes (first match)
	insert string
}

func sp(kind, op, arg string) string {
	return fmt.Sprintf("taintsink.Str(taintsink.%s, %q, %s)", kind, op, arg)
}
func sps(kind, op, arg string) string {
	return fmt.Sprintf("taintsink.Strs(taintsink.%s, %q, %s)", kind, op, arg)
}

var patches = []patch{
	// path
	{"os/file.go", "func OpenFile(name string, flag int, perm FileMode) (*File, error) {", sp("Path", "os.OpenFile", "name")},
	{"os/file.go", "func Mkdir(name string, perm FileMode) error {", sp("Path", "os.Mkdir", "name")},
	{"os/file.go", "func Chdir(dir string) error {", sp("Path", "os.Chdir", "dir")},
	{"os/file.go", "func Rename(oldpath, newpath string) error {", sp("Path", "os.Rename", "oldpath") + "; " + sp("Path", "os.Rename", "newpath")},
	{"os/file.go", "func Readlink(name string) (string, error) {", sp("Path", "os.Readlink", "name")},
	{"os/stat.go", "func Stat(name string) (FileInfo, error) {", sp("Path", "os.Stat", "name")},
	{"os/stat.go", "func Lstat(name string) (FileInfo, error) {", sp("Path", "os.Lstat", "name")},
	{"os/dir.go", "func ReadDir(name string) ([]DirEntry, error) {", sp("Path", "os.ReadDir", "name")},
	{"os/path.go", "func MkdirAll(path string, perm FileMode) error {", sp("Path", "os.MkdirAll", "path")},
	{"os/path.go", "func RemoveAll(path string) error {", sp("Path", "os.RemoveAll", "path")},
	{"os/file_unix.go", "func Remove(name string) error {", sp("Path", "os.Remove", "name")},
	{"os/file_unix.go", "func Truncate(name string, size int64) error {", sp("Path", "os.Truncate", "name")},
	{"os/file_unix.go", "func Link(oldname, newname string) error {", sp("Path", "os.Link", "oldname") + "; " + sp("Path", "os.Link", "newname")},
	{"os/file_unix.go", "func Symlink(oldname, newname string) error {", sp("Path", "os.Symlink", "newname")},
	// command
	{"os/exec.go", "func StartProcess(name string, argv []string, attr *ProcAttr) (*Process, error) {", sp("Command", "os.StartProcess", "name") + "; " + sps("Command", "os.StartProcess.argv", "argv")},
	{"os/exec/exec.go", "func Command(name string, arg ...string) *Cmd {", sp("Command", "exec.Command", "name") + "; " + sps("Command", "exec.Command.arg", "arg")},
	{"os/exec/exec.go", "func (c *Cmd) Start() error {", sp("Command", "exec.Cmd.Start", "c.Path") + "; " + sps("Command", "exec.Cmd.Start.args", "c.Args") + "; " + sps("Command", "exec.Cmd.Start.env", "c.Env") + "; " + sp("Path", "exec.Cmd.Start.dir", "c.Dir")},
	// host
	{"net/dial.go", "func (d *Dialer) DialContext(ctx context.Context, network, address string) (Conn, error) {",
		`if len(network) >= 4 && network[:4] == "unix" { ` + sp("Path", "net.Dialer.DialContext(unix)", "address") + ` } else { ` + sp("Host", "net.Dialer.DialContext", "address") + ` }`},
	{"net/lookup.go", "func (r *Resolver) LookupHost(ctx context.Context, host string) (addrs []string, err error) {", sp("Host", "net.Resolver.LookupHost", "host")},
	{"net/lookup.go", "func (r *Resolver) LookupIPAddr(ctx context.Context, host string) ([]IPAddr, error) {", sp("Host", "net.Resolver.LookupIPAddr", "host")},
	{"net/http/request.go", "func NewRequestWithContext(ctx context.Context, method, url string, body io.Reader) (*Request, error) {", sp("URL", "http.NewRequest", "url")},
	{"net/http/client.go", "func (c *Client) do(req *Request) (retres *Response, reterr error) {", `if req != nil && req.URL != nil { ` + sp("Host", "http.Client.do", "req.URL.Host") + ` }`},
	// query
	{"database/sql/sql.go", "func (db *DB) prepareDC(ctx context.Context, dc *driverConn, release func(error), cg stmtConnGrabber, query string) (*Stmt, error) {", sp("Query", "sql.prepare", "query")},
	{"database/sql/sql.go", "func (db *DB) execDC(ctx context.Context, dc *driverConn, release func(error), query string, args []any) (res Result, err error) {", sp("Query", "sql.exec", "query")},
	{"database/sql/sql.go", "func (db *DB) queryDC(ctx, txctx context.Context, dc *driverConn, releaseConn func(error), query string, args []any) (*Rows, error) {", sp("Query", "sql.query", "query")},
	// template
	{"text/template/template.go", "func (t *Template) Parse(text string) (*Template, error) {", sp("Template", "template.Parse", "text")},
	// log
	{"log/log.go", "*buf = appendOutput(*buf)", `if taintsink.Hook != nil { ` + sp("Log", "log.output", "string(*buf)") + ` }`},
	{"log/slog/logger.go", "func (l *Logger) log(ctx context.Context, level Level, msg string, args ...any) {", sp("Log", "slog.msg", "msg") + "; taintsink.Any(taintsink.Log, \"slog.arg\", args)"},
}

func main() {
	out := flag.String("out", "", "output directory (required)")
	goroot := flag.String("goroot", "", "GOROOT (default: `go env GOROOT`)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: taintoverlay -out DIR")
		os.Exit(2)
	}
	if *goroot == "" {
		b, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			fatal(err)
		}
		*goroot = strings.TrimSpace(string(b))
	}
	abs, _ := filepath.Abs(*out)
	replace := map[string]string{}

	// new std package
	sinkSrc := filepath.Join(*goroot, "src", "runtime", "taintsink", "taintsink.go")
	sinkDst := filepath.Join(abs, "files", "runtime", "taintsink", "taintsink.go")
	write(sinkDst, sinkPkg)
	replace[sinkSrc] = sinkDst

	byFile := map[string][]patch{}
	var order []string
	for _, p := range patches {
		if _, ok := byFile[p.file]; !ok {
			order = append(order, p.file)
		}
		byFile[p.file] = append(byFile[p.file], p)
	}
	for _, f := range order {
		src := filepath.Join(*goroot, "src", f)
		b, err := os.ReadFile(src)
		if err != nil {
			fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for _, p := range byFile[f] {
			done := false
			for i, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), p.anchor) && !strings.HasPrefix(l, "//") {
					lines = append(lines[:i+1], append([]string{p.insert}, lines[i+1:]...)...)
					done = true
					break
				}
			}
			if !done {
				fatal(fmt.Errorf("anchor not found in %s: %q (Go version changed?)", f, p.anchor))
			}
		}
		// add the import right after the package clause
		for i, l := range lines {
			if strings.HasPrefix(l, "package ") {
				lines = append(lines[:i+1], append([]string{`import "runtime/taintsink"`}, lines[i+1:]...)...)
				break
			}
		}
		dst := filepath.Join(abs, "files", f)
		write(dst, strings.Join(lines, "\n"))
		replace[src] = dst
	}
	j, _ := json.MarshalIndent(map[string]any{"Replace": replace}, "", " ")
	write(filepath.Join(abs, "overlay.json"), string(j))
	fmt.Printf("-tags=taintoverlay -overlay=%s\n", filepath.Join(abs, "overlay.json"))
}

func write(p, s string) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "taintoverlay:", err); os.Exit(1) }
