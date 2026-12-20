// Making a new break-glass card: the form, the preview and creation.

package server

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/backbar-dev/interlock/internal/breakglass"
	"github.com/backbar-dev/interlock/internal/roles"
	"github.com/backbar-dev/interlock/internal/store"
)

// --- The new-card form ---

// newCardView is the new-card form, with what has been chosen so far.
type newCardView struct {
	Label, Note string
	App         string // the chosen app's name
	Apps        []newCardApp
	Designs     []designChoice
	Design      int64
	PreviewURL  string
	Caption     string
	ChooseFirst string
	// RoleCSS hides, for each role chosen, the pages it does not reach.
	// App and role names are lower-case letters, digits, "-" and "_"
	// (roles.ValidName), so they are safe in a selector.
	RoleCSS template.CSS
}

type newCardApp struct {
	Name, Label string
	Token       tokenView
	Cards       string
	Reach       reachView
	Pages       []newCardPage
	PagesHint   string
	Disabled    bool
	Checked     bool
	// Roles are the choices with a reachable page, even when there is only one.
	Roles                 []newCardRole
	RoleHeading, RoleHint string
}

// newCardRole is one role a new card may hold.
type newCardRole struct {
	Role, Label, Says string
	Checked           bool
}

type newCardPage struct {
	Path, Label, URL string
	Checked          bool
	// Reach are the roles, of those a card may hold, that reach the page,
	// so the form can hide a page the chosen role does not reach.
	Reach []string
}

type designChoice struct {
	ID       int64
	Name     string
	Size     string
	Caption  string
	Checked  bool
	ThumbURL string
}

func (s *Server) handleAdminBreakNew(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	app := q.Get("app")
	role := q.Get("role." + app)
	if role == "" {
		role = q.Get("role")
	}
	s.renderNewCard(w, r, http.StatusOK, q.Get("label"), q.Get("note"), app, role, q.Get("page."+app), q.Get("design"), "")
}

// cardRoles lists the roles the app permits, in manifest order.
func cardRoles(a *roles.App) []string {
	out := []string{}
	for _, r := range a.RoleOrder {
		if a.CardMayHold(r) {
			out = append(out, r)
		}
	}
	return out
}

// cardReaches checks a new card's destination. The caller also checks
// that the page is one of the app's declared card pages.
func cardReaches(a *roles.App, role, page string) bool {
	if !a.CardMayHold(role) || a.RequiresFactor() || len(a.Hosts) == 0 {
		return false
	}
	d, ok := a.Decide(page)
	return ok && !d.Open() && roles.Admits(a, []string{role}, d.Role)
}

func hasCardLanding(a *roles.App, role string) bool {
	return a != nil && slices.ContainsFunc(a.CardPages, func(p roles.CardPage) bool {
		return cardReaches(a, role, p.Path)
	})
}

func newCardRoles(a *roles.App) []string {
	return slices.DeleteFunc(cardRoles(a), func(role string) bool { return !hasCardLanding(a, role) })
}

// renderNewCard draws the form with the values given; warning says what is
// missing after a refused create.
func (s *Server) renderNewCard(w http.ResponseWriter, r *http.Request, status int, label, note, app, role, page, design, warning string) {
	ctx := r.Context()
	v := &newCardView{Label: trimField(label), Note: trimField(note), App: app,
		ChooseFirst: msgCardChooseAppFirst}
	designs, err := s.store.ListCardDesigns(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if len(designs) == 0 {
		designs = []store.CardDesign{defaultDesign()}
	}
	v.Design, _ = strconv.ParseInt(design, 10, 64)
	chosen := designs[0]
	for _, d := range designs {
		if d.ID == v.Design {
			chosen = d
		}
	}
	v.Design = chosen.ID
	appLabel := ""
	world, err := s.loadRolesWorld(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	for _, a := range s.appRoles.Sorted() {
		na := newCardApp{Name: a.Name, Label: a.Label, Token: tokenView{Icon: iconApp, Label: a.Label, Title: a.Label},
			PagesHint: fmt.Sprintf(msgCardPagesHintRoles, a.Label), Reach: s.appReach(world, a)}
		n := 0
		for _, cr := range cardRoles(a) {
			n += len(world.cardsFor(a.Name, cr))
		}
		if n == 0 {
			na.Cards = "No cards yet"
		} else {
			na.Cards = capFirst(countWords(n, "card", "cards")) + " already"
		}
		crs := newCardRoles(a)
		chosen := ""
		if len(crs) > 0 {
			chosen = crs[0]
		}
		if a.Name == app && slices.Contains(crs, role) {
			chosen = role
		}
		na.RoleHeading, na.RoleHint = msgCardRoleHeading, msgCardHoldHint
		if !a.Backbar() && len(crs) > 1 {
			na.RoleHint = msgCardRoleHint
		} else if len(crs) == 1 && chosen == roles.UserRole {
			na.PagesHint = fmt.Sprintf(msgCardPagesHint, a.Label, a.Label)
		}
		for _, cr := range crs {
			says := msgCardRoleUserSays
			switch {
			case a.CardRole(cr):
				says = fmt.Sprintf(msgCardRoleCardSays, a.Roles[cr])
			case cr != roles.UserRole:
				says = fmt.Sprintf(msgCardHoldSays, a.Roles[cr])
			}
			na.Roles = append(na.Roles, newCardRole{Role: cr, Label: a.Roles[cr], Says: says, Checked: cr == chosen})
		}
		// The page checked is the one chosen, if the chosen role reaches it,
		// or else the first page the role reaches.
		keep := a.Name == app && hasPage(a, page) && cardReaches(a, chosen, page)
		first := true
		for _, p := range a.CardPages {
			np := newCardPage{Path: p.Path, Label: p.Label}
			for _, cr := range crs {
				if cardReaches(a, cr, p.Path) {
					np.Reach = append(np.Reach, cr)
				}
			}
			if len(np.Reach) == 0 {
				continue
			}
			np.URL = a.Hosts[0] + p.Path
			if keep {
				np.Checked = p.Path == page
			} else if first && slices.Contains(np.Reach, chosen) {
				np.Checked, first = true, false
			}
			na.Pages = append(na.Pages, np)
		}
		if len(na.Pages) == 0 {
			na.Disabled = true
			na.Cards = msgCardNoPages
		}
		if a.Name == app && !na.Disabled {
			na.Checked = true
			appLabel = a.Label
		}
		for _, cr := range na.Roles {
			v.RoleCSS += template.CSS(fmt.Sprintf("  #nc:has(input[name=\"role.%s\"][value=\"%s\"]:checked) .pages[data-for=\"%s\"] label.pg:not(.pg-%s) { display: none; }\n", a.Name, cr.Role, a.Name, cr.Role))
		}
		v.Apps = append(v.Apps, na)
	}
	for _, d := range designs {
		v.Designs = append(v.Designs, designChoice{ID: d.ID, Name: d.Name, Size: d.Size, Caption: d.Size + ", " + sizeText(d.Size),
			Checked: d.ID == chosen.ID, ThumbURL: previewURL(d.ID, v.Label, appLabel)})
	}
	v.PreviewURL = previewURL(chosen.ID, v.Label, appLabel)
	v.Caption = "Printed at " + chosen.Size + ": " + sizeText(chosen.Size)
	s.renderAdmin(w, r, status, "admin_card_new", adminData{Title: "New card", NewCard: v, Warning: warning, Script: cardFormScript})
}

func hasPage(a *roles.App, path string) bool {
	for _, p := range a.CardPages {
		if p.Path == path {
			return true
		}
	}
	return false
}

// previewURL is the address of a preview of a card in design id.
func previewURL(id int64, label, app string) string {
	q := url.Values{"design": {strconv.FormatInt(id, 10)}}
	if label != "" {
		q.Set("label", label)
	}
	if app != "" {
		q.Set("app", app)
	}
	return "/admin/break/preview.svg?" + q.Encode()
}

// handleAdminBreakPreview draws a card not yet made, for the new-card form:
// the design chosen, the location typed and the app's label.
func (s *Server) handleAdminBreakPreview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, _ := strconv.ParseInt(q.Get("design"), 10, 64)
	d, err := s.cardDesign(r.Context(), id)
	if err != nil {
		s.adminError(w, r)
		return
	}
	label := clampLabel(trimField(q.Get("label")))
	if label == "" {
		label = sampleLocation
	}
	card := breakglass.Card{Design: s.drawDesign(r.Context(), d), Location: label, App: clampLabel(trimField(q.Get("app")))}
	s.drawSVG(w, r, card)
}

// handleAdminBreakCreate makes a card. A card opens one of an app's card
// pages, holding a role the app lets a card hold (roles.App.CardMayHold),
// and nothing more. A form that names a group is
// refused, since a card can no longer be made for a group.
func (s *Server) handleAdminBreakCreate(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	label := trimField(r.PostFormValue("label"))
	note := trimField(r.PostFormValue("note"))
	app := r.PostFormValue("app")
	page := r.PostFormValue("page." + app)
	// Older User forms sent no role. Never substitute a different role
	// from a manifest loaded since the form was opened.
	role := r.PostFormValue("role." + app)
	if role == "" {
		role = roles.UserRole
	}
	design := r.PostFormValue("design")
	refuse := func(msg string) {
		s.renderNewCard(w, r, http.StatusBadRequest, label, note, app, role, page, design, msg)
	}
	// "Show the preview", without a script, shows the form again.
	if r.PostFormValue("preview") != "" {
		s.renderNewCard(w, r, http.StatusOK, label, note, app, role, page, design, "")
		return
	}
	if label == "" {
		refuse(msgCardNoLocation)
		return
	}
	if !validCardLabel(label) {
		refuse(msgCardBadLocation)
		return
	}
	if len([]rune(label)) > maxCardLabel {
		refuse(msgCardLocationTooLong)
		return
	}
	a, ok := s.appRoles.Apps[app]
	if !ok || !s.appRoles.Has(app, roles.UserRole) {
		refuse(msgCardNoApp)
		return
	}
	if !a.CardMayHold(role) {
		msg := msgCardNoRole
		if a.Backbar() {
			msg = msgCardHoldHint
		}
		refuse(msg)
		return
	}
	// A scan may open only a page the app's snippet offers to cards, and
	// only one that the card's role reaches.
	if !hasPage(a, page) || !hasCardLanding(a, role) {
		refuse(msgCardNoPage)
		return
	}
	if !cardReaches(a, role, page) {
		refuse(fmt.Sprintf(msgCardPageNeedsRole, a.Roles[role]))
		return
	}
	designID, _ := strconv.ParseInt(design, 10, 64)
	if _, found, err := s.store.GetCardDesign(r.Context(), designID); err != nil {
		s.adminError(w, r)
		return
	} else if !found {
		refuse(msgCardNoDesign)
		return
	}
	tokenEnc, tokenHash, err := s.newToken()
	if err != nil {
		s.adminError(w, r)
		return
	}
	redirect := "https://" + a.Hosts[0] + page
	id, err := s.store.CreateBreakGlassCode(r.Context(), store.BreakGlassCode{
		Label: label, Note: note, App: app, Role: role, TokenEnc: tokenEnc, TokenHash: tokenHash,
		Redirect: redirect, DesignID: designID,
	})
	if err != nil {
		refuse(fmt.Sprintf(msgCardTaken, label))
		return
	}
	s.forgetRoles()
	s.auditAdmin(r, store.AdminActionBreakCreate, label, "app="+app+" role="+role+" page="+page)
	s.emailOtherAdmins(s.adminActor(r), fmt.Sprintf(msgCardCreatedSubj, a.Label), []string{label + " · opens " + a.Label + " · " + a.Roles[role] + " · " + a.Hosts[0] + page})
	s.redirectDone(w, r, "/admin/break/"+strconv.FormatInt(id, 10), "card-created", "")
}
