package main

import "errors"

// Missing return reachability is a runtime dependency, not a change to the
// saved enable switch. Other configuration errors still fail validation.
var errClientReturnUnavailable = errors.New("client return path unavailable")

func inactiveReturnPolicies(c Config) map[string]string {
	result := map[string]string{}
	for _, r := range allPolicyRules(c) {
		if r.Disabled || r.VRF == "" {
			continue
		}
		r = policyActiveIngresses(c, r)
		if len(enabledIngressNames(c, r.Ingress, r.Ingresses)) == 0 {
			result[r.Name] = "Client ingress interface is disabled"
			continue
		}
		if _, err := vrfPolicyReturns(c, r); err != nil {
			result[r.Name] = err.Error()
		}
	}
	return result
}
