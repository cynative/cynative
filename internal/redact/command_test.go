package redact_test

import (
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestRedact_ShellWords(t *testing.T) {
	t.Parallel()

	const mask = "[REDACTED:credential-field]"
	const reference = "${{ secrets.DB_PASSWORD }}"
	const option = "app --password="
	for _, tc := range []struct{ in, want string }{
		{option + "'" + reference + "' keep", option + "'" + reference + "' keep"},
		{option + reference + " keep", option + reference + " keep"},
		{`app --password="${{ secrets.DB_PASSWORD }}" keep`, `app --password="${{ secrets.DB_PASSWORD }}" keep`},
		{`app --password=${{ x }}CANARY keep`, option + mask + " keep"},
		{`app --password=${{ format('}}', x) }}CANARY keep`, option + mask + " keep"},
		{`app --password=${{ secrets.DB_PASSWORD || 'CANARY' }} keep`, option + mask + " keep"},
		{`app --password=pre#CANARY keep`, option + mask + " keep"},
		{`app --password=pre\CANARY keep`, option + mask + " keep"},
		{`app --password='pre\CANARY' keep`, option + mask + " keep"},
		{`app --password="pre\CANARY" keep`, option + mask + " keep"},
		{`app --password pre"CANARY" keep`, "app --password " + mask + " keep"},
		{`app --password # keep`, "app --password # keep"},
		{`app --password=#CANARY keep`, option + mask + " keep"},
		{`"--password","a CANARY"`, `"--password","` + mask + `"`},
		{`export PASSWORD=CANARY; echo ok`, "export PASSWORD=" + mask + "; echo ok"},
		{`export API_TOKEN=$VAR # keep`, "export API_TOKEN=$VAR # keep"},
		{`PASSWORD=$VAR # keep`, "PASSWORD=$VAR # keep"},
		{`PASSWORD=$VAR-CANARY`, "PASSWORD=" + mask},
		{`DB_HOST=x`, "DB_HOST=x"},
		{"DB_HOST=db.internal\nDB_PASSWORD=CANARY\n", "DB_HOST=db.internal\nDB_PASSWORD=" + mask + "\n"},
		{"export APP_ENV=staging\nexport API_TOKEN=CANARY\n", "export APP_ENV=staging\nexport API_TOKEN=" + mask + "\n"},
		{`docker run -e DB_PASSWORD=CANARY app:latest`, "docker run -e DB_PASSWORD=" + mask + " app:latest"},
		{`app --password "$VAR" keep`, `app --password "$VAR" keep`},
		{`app --password '$VAR' keep`, "app --password " + mask + " keep"},
		{`app --password ${VAR} keep`, "app --password ${VAR} keep"},
		{`app --token --password='not closed`, withheldUnit},
	} {
		for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
			if got := r.Redact(tc.in); got != tc.want || r.Redact(got) != got {
				t.Errorf("Redact(%q) = %q, want %q and stable", tc.in, got, tc.want)
			}
		}
	}
}
