package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// defaultProxy is the Go module proxy asked by --latest.
const defaultProxy = "https://proxy.golang.org"

// latestOpts turns on the network step of --newer. It sends the module path
// (and, for a download, the version) to the proxy and nothing else.
type latestOpts struct {
	Proxy string
}

const maxZip = 200 << 20 // a module zip above this is refused

// fetchLatest asks the proxy for the latest release of the module.
func fetchLatest(proxy, module string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	u := strings.TrimRight(proxy, "/") + "/" + escapeModule(module) + "/@latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", u, resp.Status)
	}
	var info struct{ Version string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return "", err
	}
	if info.Version == "" {
		return "", fmt.Errorf("%s returned no version", u)
	}
	return info.Version, nil
}

// downloadModule fetches module@version from the proxy and unpacks it into dst
// (the module root, without the module@version prefix).
func downloadModule(proxy, module, version, dst string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	u := strings.TrimRight(proxy, "/") + "/" + escapeModule(module) + "/@v/" + escapeModule(version) + ".zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", u, resp.Status)
	}
	f, err := os.CreateTemp("", "crbxfz-zip-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxZip+1))
	if err != nil {
		return err
	}
	if n > maxZip {
		return fmt.Errorf("the module zip is larger than %d MiB", maxZip>>20)
	}
	zr, err := zip.OpenReader(f.Name())
	if err != nil {
		return err
	}
	defer zr.Close()
	prefix := module + "@" + version + "/"
	for _, e := range zr.File {
		if !strings.HasPrefix(e.Name, prefix) || strings.HasSuffix(e.Name, "/") {
			continue
		}
		rel := strings.TrimPrefix(e.Name, prefix)
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe path in module zip: %s", e.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := e.Open()
		if err != nil {
			return err
		}
		w, err := os.Create(target)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(w, rc)
		rc.Close()
		w.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
