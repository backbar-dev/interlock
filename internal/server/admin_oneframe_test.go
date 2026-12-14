package server

import (
	"io"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// oneFrameControls are the classes that draw a control, a table row, a token
// or a picture. A control is drawn with its own edge wherever it sits, so a
// control may stand inside a panel. Anything else that has a border or a fill
// is a box, and a box may not stand inside another box.
var oneFrameControls = map[string]string{
	"tok": "token", "tag": "token", "bb-token": "token", "apptok": "token", "pill": "token", "rec": "token",
	"dtrig": "button", "btnlink": "button", "quietbtn": "button", "ghost": "button", "link": "button", "add": "button",
	"seg": "the segmented filter, a control", "swatch": "control", "preset": "control",
	"rrow": "table row", "grow": "table row", "pv-grow": "table row", "colhead": "table row",
	"cardimg": "picture", "mini": "picture", "who": "avatar",
	"sx": "search field", "sx-big": "search field", "sx-list": "search results",
	"savebar": "the bar of a form's buttons", "attn": "a notice", "rstrip": "a notice", "changes": "a notice",
	"ok": "a notice", "err": "a notice", "warn": "a notice",
	"pop": "a floating menu", "dialog": "a dialog over its scrim", "scrim": "a dialog over its scrim",
	"side": "the navigation", "me": "the navigation", "sx-key": "a key cap", "segs": "a segmented control",
	"totp-key": "a value to copy",
}

var (
	cssRule    = regexp.MustCompile(`([^{}@]+)\{([^{}]*)\}`)
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	styleBlock = regexp.MustCompile(`(?s)<style[^>]*>(.*?)</style>`)
	classToken = regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`)
)

// boxedClasses reads the CSS in the templates and returns each class that
// draws a full border or a fill. A class that some rule resets with
// "border: 0" or "background: none" is not a box.
func boxedClasses(css string) map[string]bool {
	css = cssComment.ReplaceAllString(css, "")
	box, reset := map[string]bool{}, map[string]bool{}
	for _, m := range cssRule.FindAllStringSubmatch(css, -1) {
		isBox, isReset := false, false
		for _, d := range strings.Split(m[2], ";") {
			k, v, ok := strings.Cut(d, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch {
			case k == "border" || k == "outline":
				if v == "0" || v == "none" {
					isReset = true
				} else {
					isBox = true
				}
			case k == "background" || k == "background-color":
				if v == "none" || v == "transparent" || v == "inherit" || v == "0" {
					isReset = true
				} else {
					isBox = true
				}
			}
		}
		for _, sel := range strings.Split(m[1], ",") {
			sel = strings.TrimSpace(sel)
			parts := strings.Fields(strings.NewReplacer(">", " ", "+", " ", "~", " ").Replace(sel))
			if len(parts) == 0 {
				continue
			}
			last := parts[len(parts)-1]
			if strings.Contains(last, ":") || strings.Contains(last, "[") {
				continue // a state or an attribute rule, not the base look
			}
			found := classToken.FindAllStringSubmatch(last, -1)
			if len(found) != 1 {
				continue // a rule for a combination of classes is a state of its base class
			}
			for _, c := range found {
				if isBox {
					box[c[1]] = true
				}
				if isReset {
					reset[c[1]] = true
				}
			}
		}
	}
	for c := range reset {
		delete(box, c)
	}
	return box
}

var voidTags = map[string]bool{"input": true, "img": true, "br": true, "hr": true, "meta": true, "link": true, "source": true, "path": true, "use": true}

// nestedBoxes reads one template and lists each box that stands inside
// another box other than the page.
func nestedBoxes(src string, box map[string]bool) []string {
	z := html.NewTokenizer(strings.NewReader(styleBlock.ReplaceAllString(src, "")))
	type el struct {
		tag   string
		boxed bool
		name  string
	}
	var stack []el
	var out []string
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() == io.EOF {
				return out
			}
			return out
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			var classes []string
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				if string(k) == "class" {
					classes = strings.Fields(string(v))
				}
			}
			controlTag := tag == "input" || tag == "button" || tag == "select" || tag == "textarea" || tag == "summary" || tag == "a" || tag == "span" || tag == "img" || tag == "kbd"
			isBox := false
			for _, c := range classes {
				if strings.Contains(c, "{{") || strings.Contains(c, "}}") {
					continue
				}
				if _, ok := oneFrameControls[c]; ok {
					isBox = false
					controlTag = true
					break
				}
				if box[c] {
					isBox = true
				}
			}
			if controlTag {
				isBox = false
			}
			if isBox {
				for _, up := range stack {
					if up.boxed {
						out = append(out, up.name+" holds "+tag+"."+strings.Join(classes, "."))
						break
					}
				}
			}
			if !voidTags[tag] && tt == html.StartTagToken {
				stack = append(stack, el{tag, isBox, tag + "." + strings.Join(classes, ".")})
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].tag == tag {
					stack = stack[:i]
					break
				}
			}
		}
	}
}

// No page puts a bordered or tinted box inside another bordered or tinted
// box. Inside a panel a group is set apart by a heading, by space, by a
// divider or by a rule on its left edge. The test reads the CSS and the
// markup of every admin template, and a planted fault proves it sees a
// nested box.
func TestNoBoxInsideABox(t *testing.T) {
	box := boxedClasses(`.outer { border: 1px solid red; } .inner { background: #eee; } .reset { border: 1px solid; } .reset { border: 0; }`)
	if !box["outer"] || !box["inner"] || box["reset"] {
		t.Fatalf("the box reader misjudges its own sample: %v", box)
	}
	if got := nestedBoxes(`<div class="outer"><p><div class="inner">x</div></p></div>`, box); len(got) != 1 {
		t.Fatalf("a planted nested box was not found: %v", got)
	}
	if got := nestedBoxes(`<div class="outer"><div class="tok inner">x</div><button class="inner">b</button></div>`, box); len(got) != 0 {
		t.Fatalf("a control was refused: %v", got)
	}
	if got := nestedBoxes(`<div class="inner"><div class="reset">x</div></div>`, box); len(got) != 0 {
		t.Fatalf("a flat box was refused: %v", got)
	}

	sources := adminSources(t)
	var css strings.Builder
	var names []string
	for name, src := range sources {
		if !strings.HasSuffix(name, ".html") || strings.Contains(name, "email_") {
			continue
		}
		names = append(names, name)
		for _, m := range styleBlock.FindAllStringSubmatch(src, -1) {
			css.WriteString(m[1])
			css.WriteString("\n")
		}
	}
	real := boxedClasses(css.String())
	sort.Strings(names)
	for _, name := range names {
		for _, n := range nestedBoxes(sources[name], real) {
			t.Errorf("%s: %s", name, n)
		}
	}
}
