package auth

import (
	"strings"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/redact"
)

// gitlabRefusedInput reports a request input the gitlab connector rejects whatever the permission level. It reads
// the same names, with the same normalization, as the checks that reject them: the smuggled controls
// (rejectGitLabSmuggledControls), the credential headers and query parameters every connector refuses
// (rejectModelSuppliedCredential) and the body credentials (rejectGitLabBodyCredential).
func gitlabRefusedInput(loc apiref.Location, name string) bool {
	switch loc {
	case apiref.LocationQuery:
		base := baseParamName(name)

		return strings.EqualFold(base, gitlabSudoParam) || strings.EqualFold(base, gitlabTokenParam) ||
			redact.IsCredentialParam(name)
	case apiref.LocationHeader:
		_, cred := redact.IsCredentialHeader(name)

		return cred || strings.EqualFold(name, gitlabSudoHeader)
	case apiref.LocationBody:
		return isGitLabCredentialParam(name)
	case apiref.LocationPath:
	}

	return false
}
