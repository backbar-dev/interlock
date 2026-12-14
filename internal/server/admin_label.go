package server

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"strings"
)

// Label is Backbar's shared appearance repository. The admin pages take its
// Backbar pack, the two typefaces that pack names and four stylesheets from a
// copy that cmd/labelcopy writes under static/label (see static/label/VENDOR.md
// and design-docs/label.md). The gateway serves that copy from its own origin,
// so the pages make no request elsewhere.
//
//go:embed static/label
var labelFS embed.FS

// labelFiles are the files of the copy that are served, each with its type, in
// the order the pages load the stylesheets. The licences in the copy are not
// served. The pack's brand.css imports ../fonts/fonts.css, and fonts.css names
// the font files beside it, so each resolves under the same versioned prefix.
var labelFiles = []struct{ path, typ string }{
	{"brands/backbar/brand.css", "text/css; charset=utf-8"},
	{"ui/common.css", "text/css; charset=utf-8"},
	{"ui/instruments.css", "text/css; charset=utf-8"},
	{"ui/controls.css", "text/css; charset=utf-8"},
	{"ui/finder.css", "text/css; charset=utf-8"},
	{"brands/fonts/fonts.css", "text/css; charset=utf-8"},
	{"brands/fonts/AtkinsonHyperlegibleNext-Variable.woff2", "font/woff2"},
	{"brands/fonts/AtkinsonHyperlegibleNext-Italic-Variable.woff2", "font/woff2"},
	{"brands/fonts/Figtree-Variable.woff2", "font/woff2"},
}

// labelPreloaded are the fonts a page asks for at once, as the pack's headings
// and text use them.
var labelPreloaded = []string{
	"brands/fonts/Figtree-Variable.woff2",
	"brands/fonts/AtkinsonHyperlegibleNext-Variable.woff2",
}

// labelVersion is in the address of every served file: a hash of the files, so
// that a browser may keep each for a year and a new copy has new addresses.
var labelVersion = func() string {
	h := sha256.New()
	for _, f := range labelFiles {
		b, err := labelFS.ReadFile("static/label/" + f.path)
		if err != nil {
			panic("server: the copy of Label lacks " + f.path + "; run go run ./cmd/labelcopy")
		}
		h.Write([]byte(f.path + "\x00"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}()

const labelPrefix = "/admin/label/"

// labelAddr is the path on this host that serves one file of the copy.
func labelAddr(path string) string { return labelPrefix + labelVersion + "/" + path }

// labelLinks are the addresses the admin pages load, for the template.
type labelLinks struct {
	Styles   []string // the stylesheets, in the order to link them
	Preloads []string // the fonts to ask for early
}

func adminLabelLinks() *labelLinks {
	l := &labelLinks{}
	for _, f := range labelFiles {
		if strings.HasSuffix(f.path, "brand.css") || strings.HasPrefix(f.path, "ui/") {
			l.Styles = append(l.Styles, labelAddr(f.path))
		}
	}
	for _, p := range labelPreloaded {
		l.Preloads = append(l.Preloads, labelAddr(p))
	}
	return l
}

// labelSources are the exact addresses, on this origin, that the admin pages'
// policy allows as styles (the stylesheets and what the pack imports) and as
// fonts. A host path source matches that path only, so the policy never falls
// back to 'self'.
func (s *Server) labelSources() (styles, fonts string) {
	var st, fo []string
	for _, f := range labelFiles {
		if f.typ == "font/woff2" {
			fo = append(fo, s.origin+labelAddr(f.path))
		} else {
			st = append(st, s.origin+labelAddr(f.path))
		}
	}
	return strings.Join(st, " "), strings.Join(fo, " ")
}

// handleAdminLabel serves one file of the copy. At the current version a
// browser may keep it for a year; at any other version there is nothing to serve.
func (s *Server) handleAdminLabel(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("version") != labelVersion {
		http.NotFound(w, r)
		return
	}
	want := r.PathValue("path")
	for _, f := range labelFiles {
		if f.path != want {
			continue
		}
		b, err := labelFS.ReadFile("static/label/" + f.path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", f.typ)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
		w.Write(b)
		return
	}
	http.NotFound(w, r)
}
