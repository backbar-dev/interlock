package server

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"net/http"
	"regexp"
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
	{"ui/symbols.css", "text/css; charset=utf-8"},
	{"ui/illustrations.css", "text/css; charset=utf-8"},
	{"brands/backbar/illustrations/palette.css", "text/css; charset=utf-8"},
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

// The copy also holds Label's symbol sheet and the Backbar pack's icon. Neither
// is a served file of the admin pages' own address list: the pages write the
// sheet into their frame (labelSymbols), and the pack's icon is the tab icon
// of a server that sets no logo (handleTabIcon).
const (
	labelSymbolsPath = "static/label/ui/symbols.svg"
	labelIconPath    = "static/label/brands/backbar/icon.svg"
)

// labelSymbols is the symbol sheet, written once into the frame of each admin
// page, straight after the opening body tag. The copy is Label's file,
// unchanged (see static/label/VENDOR.md), so it is trusted markup.
var labelSymbols = func() template.HTML {
	b, err := labelFS.ReadFile(labelSymbolsPath)
	if err != nil {
		panic("server: the copy of Label lacks its symbol sheet; run go run ./cmd/labelcopy")
	}
	return template.HTML(b)
}()

var symbolTag = regexp.MustCompile(`(?s)<symbol id="(bb-sym-[a-z-]+)".*?</symbol>`)

// labelSymbolSubset is a sheet of only the named symbols, drawn from the same
// file, for the pages that do not load Label's stylesheets. A name that the
// sheet lacks is a programming error.
func labelSymbolSubset(ids ...string) template.HTML {
	have := map[string]string{}
	for _, m := range symbolTag.FindAllStringSubmatch(string(labelSymbols), -1) {
		have[m[1]] = m[0]
	}
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" class="bb-sprite" width="0" height="0" aria-hidden="true" focusable="false">`)
	for _, id := range ids {
		sym, ok := have[id]
		if !ok {
			panic("server: Label's symbol sheet has no " + id)
		}
		b.WriteString(sym)
	}
	b.WriteString("</svg>")
	return template.HTML(b.String())
}

// symbolPlaceholder stands in the frame of a person-facing page (base.html)
// until the page is made: withPersonSymbols then writes in the symbols that the
// page draws, and nothing on a page that draws none. Those pages load none of
// Label's stylesheets, so each carries only its own few symbols.
const symbolPlaceholder template.HTML = `<svg class="bb-sprite" data-symbols></svg>`

var symbolUse = regexp.MustCompile(`href="#(bb-sym-[a-z-]+)"`)

// withPersonSymbols replaces the placeholder in a made page with a sheet of the
// symbols that the page refers to.
func withPersonSymbols(page []byte) []byte {
	var ids []string
	seen := map[string]bool{}
	for _, m := range symbolUse.FindAllSubmatch(page, -1) {
		if id := string(m[1]); !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sheet := ""
	if len(ids) > 0 {
		sheet = string(labelSymbolSubset(ids...))
	}
	return bytes.Replace(page, []byte(symbolPlaceholder), []byte(sheet), 1)
}

const sceneDir = "static/label/brands/backbar/illustrations/"

// labelScene is one of Label's scenes, as inline markup for a page. The page
// words say what each scene shows, so a scene is decoration: it carries
// aria-hidden and focusable="false" and the class bb-scene, as Label's own
// accessor adds them (ui/ILLUSTRATIONS.md). The gateway embeds the copy and
// does not import Label, so it adds them here. A scene the copy lacks is a
// programming error.
func labelScene(name string) template.HTML {
	b, err := labelFS.ReadFile(sceneDir + name + ".svg")
	if err != nil {
		panic("server: the copy of Label lacks the scene " + name + "; run go run ./cmd/labelcopy")
	}
	s := string(b)
	const open = "<svg "
	if !strings.HasPrefix(s, open) {
		panic("server: the scene " + name + " does not start with an svg element")
	}
	return template.HTML(open + `class="bb-scene" aria-hidden="true" focusable="false" ` + s[len(open):])
}

// personScene is the scene for a person-facing page, which loads none of
// Label's stylesheets. It is written into the page inside a bb-ui element, with
// the two stylesheets that a scene needs (the pack's palette and Label's scene
// rules) inline in the page's own style element, so that the page's policy is
// the one it already has.
func personScene(name string) (scene template.HTML, css template.CSS) {
	pal, _ := labelFS.ReadFile(sceneDir + "palette.css")
	ill, _ := labelFS.ReadFile("static/label/ui/illustrations.css")
	return `<div class="bb-ui pk-scene">` + labelScene(name) + `</div>`, template.CSS(ill) + "\n" + template.CSS(pal)
}

// tabIconVersion is in the address of the pack's tab icon: the first sixteen
// hexadecimal digits of a hash of its bytes, so that a browser may keep it for
// a year.
var tabIconVersion = func() string {
	b, err := labelFS.ReadFile(labelIconPath)
	if err != nil {
		panic("server: the copy of Label lacks the pack's icon; run go run ./cmd/labelcopy")
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:16]
}()

const tabIconPrefix = "/icon/"

// tabIconAddr is the address, on this host, of the pack's square icon.
func tabIconAddr() string { return tabIconPrefix + tabIconVersion + "/icon.svg" }

// handleTabIcon serves the Backbar pack's square icon, for a server that sets
// no logo. At the current version a browser may keep it for a year; at any
// other version there is nothing to serve. The icon is the same for everyone,
// so shared caches may keep it.
func (s *Server) handleTabIcon(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("version") != tabIconVersion {
		http.NotFound(w, r)
		return
	}
	b, err := labelFS.ReadFile(labelIconPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(b)
}

// labelLinks are the addresses the admin pages load, for the template.
type labelLinks struct {
	Styles   []string      // the stylesheets, in the order to link them
	Preloads []string      // the fonts to ask for early
	Symbols  template.HTML // Label's symbol sheet, written once into the frame
	Icon     string        // the tab icon, when the server sets no logo
}

func adminLabelLinks() *labelLinks {
	l := &labelLinks{Symbols: labelSymbols}
	for _, f := range labelFiles {
		if strings.HasSuffix(f.path, "brand.css") || strings.HasSuffix(f.path, "palette.css") || strings.HasPrefix(f.path, "ui/") {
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
