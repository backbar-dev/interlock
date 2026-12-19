package policy_test

import "github.com/backbar-dev/interlock/internal/policy"

// allKindsExt is the readers the catalogue's role gates name, which the
// reference-model tests judge.
var allKindsExt = map[string]bool{policy.ReaderPerson: true, policy.ReaderNetwork: true, policy.ReaderCard: true}
