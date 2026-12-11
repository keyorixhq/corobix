package entries

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// LoadDir reads every <id>.conf of dir, in name order, and finds its patch
// files. If any entry breaks a rule the result has no entries and an Errors
// value that lists all broken rules of all files. A directory with no conf is an
// error, so that a wrong path does not read as "nothing to check".
//
// Hidden files are skipped, as the script's *.conf glob skips them.
func LoadDir(dir string) ([]Entry, []Warning, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var (
		out   []Entry
		warns []Warning
		errs  Errors
		found int
	)
	used := map[string]bool{}
	var patches []string
	for _, de := range des { // ReadDir sorts by name
		name := de.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if strings.HasSuffix(name, ".patch") {
			patches = append(patches, name)
		}
		id, ok := strings.CutSuffix(name, ".conf")
		if !ok {
			continue
		}
		found++
		e, w, es := loadConf(dir, id)
		warns = append(warns, w...)
		e.Dir = dir
		if len(es) == 0 {
			es = resolvePatches(dir, &e, used)
		}
		if len(es) > 0 {
			errs = append(errs, es...)
			continue
		}
		out = append(out, e)
	}
	if found == 0 {
		return nil, nil, fmt.Errorf("no *.conf file in %s", dir)
	}
	if len(errs) > 0 {
		return nil, warns, errs
	}
	for _, p := range patches {
		if !used[p] {
			warns = append(warns, Warning{File: p, Msg: "no entry uses this patch"})
		}
	}
	return out, warns, nil
}

func loadConf(dir, id string) (Entry, []Warning, Errors) {
	unreadable := func(rule string) Errors { return Errors{{File: id + ".conf", Rule: rule}} }
	path := filepath.Join(dir, id+".conf")
	// Stat before open: opening a named pipe would block.
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		return Entry{}, nil, unreadable("is not a readable regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return Entry{}, nil, unreadable("cannot be opened")
	}
	defer f.Close()
	return parse(f, id)
}

// resolvePatches sets e.PatchFiles: the files PATCH names (separated by white
// space), else <id>.patch, all relative to dir. A plant entry needs every one of
// them; a selftest entry may have none. A name that leaves dir is refused.
//
// No error carries the system's message: it would repeat the name from PATCH.
func resolvePatches(dir string, e *Entry, used map[string]bool) Errors {
	var errs Errors
	line := e.Lines["PATCH"]
	bad := func(rule string) { errs = append(errs, &Error{File: e.ID + ".conf", Line: line, Rule: rule}) }

	names := []string{e.ID + ".patch"}
	if e.Patch != "" {
		names = strings.Fields(e.Patch)
		if len(names) == 0 && e.Kind == KindPlant {
			bad("PATCH names no file")
		}
	}
	for i, n := range names {
		which := "the patch file " + e.ID + ".patch"
		if e.Patch != "" {
			which = fmt.Sprintf("file %d of PATCH", i+1)
		}
		if !filepath.IsLocal(n) {
			bad(which + " is not a path inside the entries directory")
			continue
		}
		path := filepath.Join(dir, n)
		st, err := os.Stat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if e.Kind == KindPlant {
				bad(which + " does not exist")
			}
		case err != nil || !st.Mode().IsRegular():
			bad(which + " is not a readable regular file")
		default:
			used[filepath.Clean(n)] = true
			e.PatchFiles = append(e.PatchFiles, path)
		}
	}
	return errs
}
