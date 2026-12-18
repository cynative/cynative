package k8s

import "slices"

// Operation describes the classification even if the verb or object is
// forbidden. The classifier can retain arbitrary HTTP methods and path
// segments, so report only known verbs and literal catalog matches.
func (vp *ViewPolicy) Operation(ri RequestInfo) string {
	switch ri.Verb {
	case verbGet, verbHead, verbList, verbWatch, verbProxy, verbDelete, verbPatch,
		"create", "update", "deletecollection", "options", "post", "put":
		return ri.Verb + ":" + vp.operationTarget(ri)
	default:
		return "other"
	}
}

func (vp *ViewPolicy) operationTarget(ri RequestInfo) string {
	if !ri.IsResourceRequest {
		if match := nonResourceMatch(ri.Path); match != "" {
			return match
		}
		return "nonresource"
	}
	if vp == nil {
		return "resource"
	}

	// A wildcard may grant access but cannot vouch for the caller's spelling.
	target := ri.resourceTarget()
	for _, rule := range vp.rules {
		g := slices.Index(rule.APIGroups, ri.APIGroup)
		r := slices.Index(rule.Resources, target)
		if g >= 0 && r >= 0 {
			group := rule.APIGroups[g]
			if group == "" {
				group = "core"
			}
			return group + "/" + rule.Resources[r]
		}
	}
	return "resource"
}
