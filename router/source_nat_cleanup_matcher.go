package main

type natCleanupMatchGroup struct {
	ingress   string
	oldPaths  map[string][]int
	outputs   []string
	next      []int
	nextPaths map[string][]int
}
type natCleanupMatcher struct {
	old, next               []natCleanupRule
	groups                  []natCleanupMatchGroup
	oldMatches, nextMatches []uint8
	public, publicMask      []uint32
	publicValid             []bool
	routes                  []natSpecificRoute
	preferOld, preferNext   bool
}

// Build candidate paths once per cleanup, not once for every connection. Match
// each rule at most once per connection even when several egress paths overlap.
func newNATCleanupMatcher(old, next []natCleanupRule, routes []natSpecificRoute, preferOld, preferNext bool) *natCleanupMatcher {
	m := &natCleanupMatcher{old: old, next: next, oldMatches: make([]uint8, len(old)), nextMatches: make([]uint8, len(next)), public: make([]uint32, len(old)), publicMask: make([]uint32, len(old)), publicValid: make([]bool, len(old)), routes: routes, preferOld: preferOld, preferNext: preferNext}
	for i, r := range old {
		p, err := sourceNATPublicPrefix(r.Action.Public)
		if err == nil {
			m.public[i] = natIPv4(p.Addr())
			m.publicMask[i] = natMask(p.Bits())
			m.publicValid[i] = true
		}
	}
	for _, ingress := range natCleanupIngresses(old, next) {
		group := natCleanupMatchGroup{ingress: ingress, oldPaths: map[string][]int{}, nextPaths: map[string][]int{}}
		for i, r := range old {
			if r.Ingress != "*" && r.Ingress != ingress {
				continue
			}
			for _, output := range r.Outputs {
				if _, ok := group.oldPaths[output]; !ok {
					group.outputs = append(group.outputs, output)
				}
				group.oldPaths[output] = append(group.oldPaths[output], i)
			}
		}
		if len(group.oldPaths) == 0 {
			continue
		}
		for i, r := range next {
			if r.Ingress != "*" && r.Ingress != ingress {
				continue
			}
			group.next = append(group.next, i)
			for _, output := range r.Outputs {
				group.nextPaths[output] = append(group.nextPaths[output], i)
			}
		}
		m.groups = append(m.groups, group)
	}
	return m
}
func natCleanupFirstMatch(rules []natCleanupRule, states []uint8, indexes []int, f natCleanupFlow) int {
	for _, i := range indexes {
		if states[i] == 0 {
			states[i] = 2
			if rules[i].matches(f) {
				states[i] = 1
			}
		}
		if states[i] == 1 {
			return i
		}
	}
	return -1
}
func (m *natCleanupMatcher) needed(f natCleanupFlow) (bool, bool) {
	for i := range m.oldMatches {
		m.oldMatches[i] = 0
	}
	for i := range m.nextMatches {
		m.nextMatches[i] = 0
	}
	specific, hasSpecific, multiple := "", false, false
	if m.preferOld || m.preferNext {
		specific, hasSpecific, multiple = natSpecificOutput(m.routes, f)
	}
	if multiple && (m.preferOld || m.preferNext) {
		return false, true
	}
	found, decision := false, false
	var target natCleanupAction
	for _, g := range m.groups {
		firstNext := -2
		for _, output := range g.outputs {
			before := natCleanupFirstMatch(m.old, m.oldMatches, g.oldPaths[output], f)
			if before < 0 {
				continue
			}
			old := m.old[before]
			if old.Action.NextHop == "" && m.preferOld && hasSpecific && output != specific {
				continue
			}
			if !m.publicValid[before] || m.public[before] != f.Public&m.publicMask[before] {
				continue
			}
			if firstNext == -2 {
				firstNext = natCleanupFirstMatch(m.next, m.nextMatches, g.next, f)
			}
			after := firstNext
			if m.preferNext && hasSpecific && (after < 0 || m.next[after].Action.NextHop == "") {
				after = -1
				if specific != "" {
					after = natCleanupFirstMatch(m.next, m.nextMatches, g.nextPaths[specific], f)
				}
			} else if after < 0 || (m.next[after].Action.VRF == "" && m.next[after].Action.NextHop == "") {
				after = natCleanupFirstMatch(m.next, m.nextMatches, g.nextPaths[output], f)
			}
			action := natCleanupAction{}
			if after >= 0 {
				action = m.next[after].Action
			}
			changed := natCleanupActionChanged(old.Action, action, f.Public)
			if found && (decision != changed || target != action) {
				return false, true
			}
			found = true
			decision = changed
			target = action
		}
	}
	return found && decision, false
}

// A wildcard group represents ingress interfaces not explicitly named by any
// rule. Enumerating both explicit and wildcard paths preserves ambiguity guards.
func natCleanupIngresses(old, next []natCleanupRule) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, rules := range [][]natCleanupRule{old, next} {
		for _, r := range rules {
			if !seen[r.Ingress] {
				seen[r.Ingress] = true
				out = append(out, r.Ingress)
			}
		}
	}
	return out
}
