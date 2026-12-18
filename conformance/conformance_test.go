package conformance_test

import (
	"testing"

	"github.com/backbar-dev/interlock/conformance"
	"github.com/backbar-dev/interlock/conformance/standin"
)

// These tests run the suite against the reference stand-in, which implements
// A10 exactly. They prove that the suite can be satisfied. Run it against
// another service by calling conformance.Run with that service's Config.
// For Interlock, see internal/server/conformance_test.go.

func standinConfig() conformance.Config { return standin.Config(true, true, true) }

func TestFeatures(t *testing.T)            { conformance.Features(t, standinConfig()) }
func TestCase1_Admit(t *testing.T)         { conformance.Case1Admit(t, standinConfig()) }
func TestCase2_NoRole(t *testing.T)        { conformance.Case2NoRole(t, standinConfig()) }
func TestCase3_Stranger(t *testing.T)      { conformance.Case3Stranger(t, standinConfig()) }
func TestCase4_TwoCookies(t *testing.T)    { conformance.Case4TwoCookies(t, standinConfig()) }
func TestCase5_Renewal(t *testing.T)       { conformance.Case5Renewal(t, standinConfig()) }
func TestCase6_OtherAddress(t *testing.T)  { conformance.Case6OtherAddress(t, standinConfig()) }
func TestCase7_ReturnAddress(t *testing.T) { conformance.Case7ReturnAddress(t, standinConfig()) }
func TestCase8_CodeAndState(t *testing.T)  { conformance.Case8CodeAndState(t, standinConfig()) }
func TestCase9_SignOutEverywhere(t *testing.T) {
	conformance.Case9SignOutEverywhere(t, standinConfig())
}
func TestCase10_Limits(t *testing.T)        { conformance.Case10Limits(t, standinConfig()) }
func TestCase11_RoleRemoved(t *testing.T)   { conformance.Case11RoleRemoved(t, standinConfig()) }
func TestCase12_ForgedRemote(t *testing.T)  { conformance.Case12ForgedRemote(t, standinConfig()) }
func TestCase13_SecondFactor(t *testing.T)  { conformance.Case13SecondFactor(t, standinConfig()) }
func TestCase14_Non2xxRelayed(t *testing.T) { conformance.Case14Non2xx(t, standinConfig()) }
func TestCase15_BackbarPaths(t *testing.T)  { conformance.Case15BackbarPaths(t, standinConfig()) }
func TestCase16_NoNetworkExtension(t *testing.T) {
	conformance.Case16NoNetworkExtension(t, standin.Config(true, false, false))
}
func TestCase17_NetworkNotGranted(t *testing.T) {
	conformance.Case17NetworkNotGranted(t, standinConfig())
}
func TestCase18_RequirePerson(t *testing.T)   { conformance.Case18RequirePerson(t, standinConfig()) }
func TestCase19_ClientAddress(t *testing.T)   { conformance.Case19ClientAddress(t, standinConfig()) }
func TestCase20_DomainCookie(t *testing.T)    { conformance.Case20DomainCookie(t, standinConfig()) }
func TestCase21_OpenRedirect(t *testing.T)    { conformance.Case21OpenRedirect(t, standinConfig()) }
func TestCase22_SignOutMethod(t *testing.T)   { conformance.Case22SignOutMethod(t, standinConfig()) }
func TestCase23_CookieNameCase(t *testing.T)  { conformance.Case23CookieNameCase(t, standinConfig()) }
func TestCase24_ReaderKind(t *testing.T)      { conformance.Case24ReaderKind(t, standinConfig()) }
func TestCase25_StableKey(t *testing.T)       { conformance.Case25StableKey(t, standinConfig()) }
func TestCase26_NoReadersHeader(t *testing.T) { conformance.Case26NoReadersHeader(t, standinConfig()) }

// TestWithoutExtensions runs the whole suite against a stand-in that declares
// no network readers, no cards and no second factor: the cases that need an
// extension skip, and case 16 runs.
func TestWithoutExtensions(t *testing.T) {
	conformance.Run(t, standin.Config(false, false, false))
}
