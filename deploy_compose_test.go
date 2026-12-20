package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// composeNetworks reads each service's networks from a compose file written
// in the repository's style: services two spaces in, and each service's
// networks as one inline list ("networks: [a, b]"). A service with no such
// line is on the default network.
func composeNetworks(t *testing.T, path string) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	service := regexp.MustCompile(`^  ([a-z0-9_-]+):\s*$`)
	nets := regexp.MustCompile(`^    networks:\s*\[(.*)\]\s*$`)
	out := map[string][]string{}
	inServices, current := false, ""
	for _, l := range strings.Split(string(raw), "\n") {
		switch {
		case l == "services:":
			inServices = true
		case l != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "#"):
			inServices = false
		case inServices && service.MatchString(l):
			current = service.FindStringSubmatch(l)[1]
			out[current] = []string{"default"}
		case inServices && current != "" && nets.MatchString(l):
			var list []string
			for _, n := range strings.Split(nets.FindStringSubmatch(l)[1], ",") {
				list = append(list, strings.TrimSpace(n))
			}
			out[current] = list
		case inServices && strings.HasPrefix(strings.TrimSpace(l), "networks:") && current != "":
			t.Fatalf("%s: %s's networks are not one inline list; the test no longer reads the file", path, current)
		}
	}
	return out
}

// Finding 9 of the source review of 15 December 2026: in the standalone
// sample no service but Caddy shares a network with the gateway, so that no
// app can ask the gateway directly with an X-Forwarded-For of its choosing,
// and every app is reached only through Caddy.
func TestStandaloneSampleKeepsAppsOffTheGatewayNetwork(t *testing.T) {
	nets := composeNetworks(t, "deploy/standalone/docker-compose.yml")
	if len(nets["auth"]) == 0 || len(nets["caddy"]) == 0 || len(nets["whoami"]) == 0 {
		t.Fatalf("services read: %v", nets)
	}
	for name, list := range nets {
		if name == "auth" || name == "caddy" {
			continue
		}
		for _, n := range list {
			if slices.Contains(nets["auth"], n) {
				t.Errorf("%s shares the network %s with the gateway", name, n)
			}
		}
		shared := false
		for _, n := range list {
			shared = shared || slices.Contains(nets["caddy"], n)
		}
		if !shared {
			t.Errorf("%s shares no network with Caddy, so no guard can reach it", name)
		}
	}
}
