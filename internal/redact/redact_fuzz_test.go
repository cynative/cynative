package redact_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

// FuzzRedact pins panic-freedom and the fail-closed redaction contract over
// arbitrary response bytes (#181). Seed corpus covers known secret shapes and
// benign prose so go test exercises the interesting branches without -fuzz.
func FuzzRedact(f *testing.F) {
	f.Add(`{"code":"f({headers:{Authorization:'fixture'}})","url":"https://u:fi xture@h.test"}`)
	f.Add(`{"code":"f({headers:{Accept:'text/plain'}})","url":"http://h.test:8080/public"}`)
	f.Add(`{"code":"f({headers:{Accept:'text/plain'}});console.log('cookie')"}`)
	f.Add(`{"code":"f({headers:[{key:'Private_Token',value:'fixture'}]})"}`)
	f.Add(`{"code":"f({headers:{/* } */Cookie:'fixture'}})"}`)
	f.Add(`{"code":"f({headers:{A:'}',Cookie:'fixture'}})"}`)
	f.Add("proxies=[//u:p@h/x]")
	f.Add("proxy=(//u:p@h/x)")
	f.Add("https://h.test/items?cursor=%5B%2F%2Fb%3Ac%40d%5D")
	f.Add("https://h.test/items?cursor=[//b:c@d/x]")
	f.Add("https://h.test/x?proxies=[//u:p@h/x]")
	f.Add(`curl '-HAuthorization: Basic private-canary' --region west`)
	f.Add(`curl "--header=Cookie: private canary"tail -H 'Accept: text/plain'`)
	f.Add(`curl '-H' 'Authorization: Basic private' --region west`)
	f.Add(`{"headerſ":[{"Key":"Set-Cookie ","value":"x"},{"name":"Accept","value":"text/plain"}]}`)
	f.Add("https%3A%2F%2Fu%3Aab%252Fcd%40host%2Fx")
	f.Add("https%3A%2F%2Fh.test%3A443%2Fa%40b.test")
	f.Add("https%3A//u%3Apass%40host/x")
	f.Add("https%253A%252F%252Fu%253Apass%2540host%252Fx")
	f.Add("https://h.test/items//a@b.test")
	f.Add(`{"x":"\ud83d\ude0eyJfoo.eyJbar","y":"\\u0eyJfoo.eyJbar"}`)
	f.Add(`stray " {"url":"https:\/\/code\u006coad.github.com\/r\u003fzzq=fixture"}`)
	f.Add("https://code\tload.github.com/o?token=fixture\nsecret")
	f.Add("?si\ng=fixture\tmore")
	f.Add("?access_to\rken=fixture\r\n")
	f.Add("https://codeload.github.com/o%2523data%252Fx%3Fzzq=fixture")
	f.Add("c%25%36%66deload.github.com/o?zzq=fixture")
	f.Add("codeload.github.com/o%25%33%66zzq=fixture")
	f.Add("token=ghp_" + strings.Repeat("a", 36) + " end")
	f.Add("a perfectly ordinary sentence with no secrets")
	f.Add("  \n")
	f.Add(`["bash","-c","declare -a args=(--password data); declare -p args"]`)
	f.Add(`note <password>{"a":"data"}</password> west`)
	f.Add(`docker run -e DB_PASSWORD='{"a":"data"}' west`)
	f.Add(`run --password '{"value":"data"}' --region west`)
	f.Add(`run --token {"a":"data"} --region west`)
	f.Add(`run --page-token={"region":"west"}`)
	f.Add(`{"headers":{"X-K":"first","x-K":"second","Accept":"application/json"}}`)
	f.Add("note <password>\n```text\nplanted\n```\n</password>\n```yaml\nregion: west\n```")
	f.Add("note \"password\": \"\n```text\nplanted\n```\n\"")
	f.Add("-----BEGIN PRIVATE KEY-----\n```text\nplanted\n```\n-----END PRIVATE KEY-----")
	f.Add("note <password>value</password>\n```yaml\nregion: west\n```")
	f.Add("API_TOKEN=\n```text\nprivate-value\n```")
	f.Add("region:\n```text\nwest\n```")
	f.Add("password:\n```text\nprivate-value\n```\n")
	f.Add("- name: DB_PASSWORD\n  value:\n```\nprivate-value\n```")
	f.Add("Authorization:\r\n\r\n```text\r\nprivate\r\n```")
	f.Add("see [docs](%2F%2Fopaque-user%40h.test/x)")
	f.Add("https://h.test/items?cursor=%2F%2Fb%40c")
	f.Add("https://h.test/codeload.github.com/items?cursor=keep")
	f.Add("//h.test/repos/codeload.github.com?cursor=keep")
	f.Add("https://h.test/https://codeload.github.com/o?zzq=fixture")
	f.Add("a=https://other.example/;b=//codeload.github.com/o?zzq=fixture")
	f.Add("https://h.test/items/%2F%2Fb%3Ac%40d?cursor=%2F%2Fb%3Ac%40d")
	f.Add("https://h.test/items/%3A%2F%2Fb%3Ac%40d?cursor=%3A%2F%2Fb%3Ac%40d")
	f.Add("https://h.test/items?cursor=%20%28%2F%2Fb%3Ac%40d")
	f.Add("https://h.test/?next=git%2Bssh%3A%2F%2Fu%40h.test%2Fx")
	f.Add("https://h.test/?next=https%3A%2F%2Fu%3Ap%40h.test%2Fx proxy=%2F%2Fu%3Ap%40h.test")
	f.Add("endpoint=https://h.test/;proxy=%2F%2Fu%3Ap%40e.test")
	f.Add("a/b HTtPs:/u:p@h git+https:/a@b endpoint=https://h.test/;proxy=https://u:p%2Fq%3Fr%23s@e.test/a")
	f.Add("https://h.test/items;proxy=%2F%2Fb%3Ac%40d?cursor=part;next=%2F%2Fb%3Ac%40d")
	f.Add("endpoint=https://h.test/?cursor=part%3Bnext=%2F%2Fb%3Ac%40d")
	f.Add("https%3A%2F%2Fu%40h.test%2Fx %2F%252fu%40e.test %GG %0H")
	f.Add("\ufeff" + `<r xmlns:token="urn:list"><token:Name>west</token:Name><Password>data</Password></r>`)
	f.Add(`<r xmlns:t="https://e.test/?sig=private"><t:Name>west</t:Name></r>`)
	f.Add("'--password=a': west\n'--password=b': east\n")
	f.Add("- --region\n- west")
	f.Add("HTTP/1.1 200 OK\r\nSet-Cookie: s\r\n\r\npermissions:\n  id-token: write\n")
	f.Add("DB_PASSWORD==private\npassword == public")
	f.Add("export PASSWORD=private; echo ok\nPASSWORD=$VAR # keep\nexport API_TOKEN=$VAR # keep")
	f.Add(`app --password='${{ secrets.DB_PASSWORD }}' --token=${{ x }}tail --password # keep`)
	f.Add(`app --password=${{ format('}}', x) }}tail --api-key "$KEY"`)
	f.Add(`app --password=${{ unfinished private`)
	f.Add(`app --token --password='not closed`)
	f.Add(`"--password","multiple words"`)
	f.Add("use `Bearer <token>`\n```yaml\nkey: API_KEY\nvalue: data\n```\npublic")
	f.Add("<p>text</p>\n```yaml\npassword: private\n```\n")
	f.Add("# guide\n```yaml\npassword: |\n  example\n")
	f.Add("see <password>`value</password> here")
	f.Add("DB_PASSWORD=hidden\n---\nregion: west\n---\npassword: hidden\n")
	f.Add("permissions: {id-token: write}\nenv: {API_TOKEN: \"${{ secrets.NAME }}\", DB_PASSWORD: literal}\n")
	f.Add("region: &ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa west\n")
	f.Add("<ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/>")
	f.Add(`if [ "$tag" = latest ]; then deploy --token private; fi`)
	f.Add("secrets:\n  API_KEY: ${{ secrets.PROD_API_KEY }}\nenv:\n  TOKEN: ${{ steps.foo.outputs.token }}\n")
	f.Add(`detail "password":"private\"tail", "region":"west"`)
	f.Add(`detail 'password':'private\'tail', 'region':'west'`)
	f.Add(`detail \"password\":\"private\\\"tail\", \"region\":\"west\"`)
	f.Add(`detail \'token\':\'private\\\'tail\', \'region\':\'west\'`)
	f.Add(`note \"token\":\"private\\\\\" C:\Users\Public`)
	f.Add(`log "password": "private\"tail"` + "\nregion: west")
	f.Add(`{"options":"--password=private\u0026tail","pageToken":"--page-token=CgwI","arg":"--no-password"}`)
	f.Add(`["--page-token","cursor","--no-password","--api-key=private","--no-token=private"]`)
	f.Add(`{"options":"--client-secret=private\u0020tail"}`)
	f.Add("source: &a hidden\npassword: *a\n")
	f.Add("x: {<<: *missing}\n")
	f.Add("example: |\n  [\"unfinished\nx: {password: hidden}\n")
	f.Add("value: |\n  - name: DB_PASSWORD\n    value: |\n      hidden\n")
	f.Add("DB_PASSWORD=prefix[1]sensitive-value\nregion=west")
	f.Add("API_TOKEN={\"public\":\"sensitive-value\"}\nregion=west")
	f.Add("['--password', 'hidden', '--region', 'west']")
	f.Add("nextPageToken: west\nservice-token: hidden")
	f.Add(`{"url":"https://codeload\uff0egithub.com/o?one=codeload.github.com/o\u005d\u0020?zzq=fixture"}`)
	f.Add(`{"url":"https://codeload.github.com/o\u0020https://codeload．github.com/o?zzq=a\nsecretTAIL"}`)
	f.Add(`{"""codeload.github.com?\""codeload．github.com%3F\"codeload.github.com\\u003fQZ6X0Q`)
	f.Add(` [redacted Location data]?zzq=x ½ｃodeload.github.com/o?zzq=y ℀ｃodeload.github.com/o#z`)
	f.Add(`https://other.example//codeload.github.com/r?cursor=keep https://ｃodeload.github.com.example/o?p=q`)
	f.Add(`{"https://example.test/?sig=value":"west"}`)
	f.Add("name: DB_PASSWORD value: hidden")
	f.Add("- --password\n- hidden\nx: ignored")
	f.Add("args: [--token, hidden]\n---\npassword: 234\n")
	f.Add(`<?xml version="1.0"?><s:List xmlns:s="urn:api" password="secret" data="ordinary"><!--x-->` +
		`<s:Token><![CDATA[test]]><b>nested</b></s:Token></s:List>`)
	f.Add(`curl -H "Authorization: Bearer pre"CANARY --header=X-Test: Basic fixture`)
	f.Add(`{api-host: west, password: example}`)
	f.Add(`{ "-HAccept: x": 1, password: sibling-canary }`)
	f.Add(`"-HAccept: x": {password: sibling-canary}`)
	f.Add(`cfg: {example: "curl -H 'Accept: text/plain'", password: example}`)
	f.Add(`["curl","-H","X-Test: Token fixture","--header","Accept: text/plain"]`)
	f.Add(
		`{"k":"-----BEGIN RSA PRIVATE KEY-----\nComment: \"-----END RSA PRIVATE KEY-----\", b\n\nQ0FOQVJZ\n-----END RSA PRIVATE KEY-----","n":1}`,
	)
	f.Add(`{"k":"-----BEGIN PRIVATE KEY-----"Q0FOQVJZ-----END PRIVATE KEY-----`)
	f.Add(`LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCgABAgMEBQYHCAkKCwwNDg8QERIT\nQ0FOQVJZ\t\nCg==`)
	f.Add(`curl -H 'Authorization: Bearer hidden' --header 'Accept: x' --no-password -X GET`)
	f.Add(`app --token "not closed`)
	f.Add("https%3A%2F%2Fuser%3Apass%40h%2Ffile?access_token=x")
	f.Add("https://ｃodeload。github.com/o/r?ticket=x")
	f.Add("https://example.org/foo?%70rivate_token%5B%5D=x&nextPageToken=y")
	f.Add("x --no-token --foo--token x --token --password z")
	f.Add("gitlab glrt-" + strings.Repeat("a", 32) + " ABSK" + strings.Repeat("Z", 36))
	f.Add(strings.Repeat(`{"a":? `, 10))
	f.Add("before " + strings.Repeat("[", 150))
	f.Add(`--Api-keY","--pAsswd",""0`)
	f.Add(`{"access_token":"abc123secretvalue","expires_in":3600}`)
	f.Add("Bearer eyJhbGci.eyJzdWIi.sig123_-")
	f.Add("")
	f.Add(string([]byte{0xff, 0xfe, 'h', 'i'}))
	f.Add(`{"Variables":{"DB_PASSWORD":"hunter2","nextPageToken":"CgwI"}}`)
	f.Add(`[{"name":"DB_PASSWORD","value":"hunter2"},{"name":"DB_HOST","value":"db.internal"}]`)
	f.Add(`[{"value":"hunter2","name":"API_KEY"}]`)
	f.Add(`[{"name":"DB_PASSWORD","value":"hunt`)
	f.Add("env:\n  - name: DB_PASSWORD\n    value: hunter2\n")
	f.Add(`{"args":["--token","hunter2","--password=hunter2","--token-file","/t"]}`)
	f.Add(`["--generate-secret","--password","x",{"text":"--token","public":"d"}]`)
	f.Add("{\"password\":\"sig=x\\\nTAIL")
	f.Add(`{"service-api-key":"a","x":1,"--token=k":2,"a":["--token=v"]}`)
	f.Add("- value: v\n  name: DB_PASSWORD\n")
	f.Add("- name: DB_PASSWORD # c\n  meta:\n    a: b\n  value: |\n    x\n\n    y\n- name: N\n")
	f.Add("password: \"a\\\" \nb\"\ntoken: 'it''s\n  x'\napi_key:\n\n  v\nsecret:\n  k: v\n")
	f.Add(`{"DB_PASSW\u004fRD":"a","value":"b","value":1,"n\u0061me":"API_KEY","x":[{"y":2e999}]}`)
	f.Add(`{"name":"DB_PASSWORD","meta":{},"value":"hunt`)
	f.Add(`["sh","-c","app --token 'a b' --password=\"c\\\" d\" e\\ f --api-key","--password","--x"]`)
	f.Add(`["bash","-ec","app --token 'abc`)
	f.Add("00000000,\"--token\",\"--pAsswd=")
	f.Add(",\"sh\",\"-c\",\"--pAsswd= ")
	f.Add("pAsswd: \"\"\n 00")
	f.Add("0: \"\ntoken:\n 0ApikeY:\"")
	f.Add("pAsswd=,\"\r,\"--pAsswd=")
	f.Add("\"password\": |\n  a\n- 'name': API_KEY\n  'value': \"b\nc")
	f.Add(`["sh","-c","a --token $(e \") (\" ` + "`x`" + `) b --password ` + "`y")
	f.Add(`["bash","--noprofile","-o","pipefail","+O","x","-ec","app --password --p in"],` +
		`["\u002d\u002dtoken","--no-x","--no-token","v"]`)
	f.Add(",\"--pAsswd\",\"sh\",\"-c\",\"--token= ")
	f.Add(`["sh","--password","-o","sh","--rcfile","bash","-c","--token=a b","sh","+o","sh","-x"]`)
	f.Add("password:\n  \"a: b\"\nx:\n  'c: d'\n")
	f.Add(`["--password","[REDACTED:jwt]\q","sh","-c","app --token [REDACTED:jwt]\qs"]`)
	f.Add(",\"sh\",\"-c\",\"--pAsswd\\\"=\\\" ")
	f.Add(
		"data:\n  c: |\n    - name: DB_PASSWORD\n        # c\n      value: x\npassword:\n# c\n  \"a\nb\"\nsecret:\n  \"k\": v\ntoken: [\n  a\n]\n",
	)
	f.Add(`["sh","-c","a \"--pass\"word x; b --pass\\word=\"y z\" # --token q\r\n--token \u00`)
	f.Add(
		"{\"public\":\"cynative-location:abcdefghijklmnopqrstuvwxyz:1:codeload.github.com\",\"Location\":[\"https://e.test/x?sig=abc\"]}",
	)
	f.Add(`"{\"DB_PASSWORD\":\"hunter2\"}"`)
	f.Add(`{"r":"\"{\\\"token\\\":\\\"t\\\"}\"","n":[1,"{\"name\":\"API_KEY\",\"value\":\"k\"}"]}`)
	f.Add(`{"r": "{\"password\":\"hunt\u00`)
	f.Add(`{"r":"{\"password\":\"hunt\`)
	f.Add(`{"a" "b\"c"}`)
	f.Add(`["sh","-c","bash -c 'sh -c \"app --password=$X <(y)\"' --token ${a:-b c}; app --api-key $'x\\' y'"]`)
	f.Add(
		"? \"pass\\x77ord\"\n: a\n'token': b\nenv: [{name: DB_PASSWORD, value: &a c # d\n}, [api_key: e], {? secret : \"f",
	)
	f.Add(`["sh","-c","-e","-o","x","--","bash -c -x -- 'a --token b'"],"\"api\x5fkey\": \"c\""`)
	f.Add("? \"pass\\\n word\"\n: a\nc/d e: {name: &n # c\n DB_PASSWORD,# d\n value: b}\n? ")
	f.Add(`["sh","-c","echo \"$X$(a --token b)\" ` + "`c --password d`" + ` --api-key=<(e) f"]`)
	f.Add("x: {password: [REDACTED:jwt]x, \"name\": \"API_KEY\", value: \"g\"}]")
	f.Add("?\n\n  # c\n  password\n: a\n- ? # d\n  'token'\n  : b\n?\nsecret\n: c\n?")
	f.Add(`"\u003cpassword>x"`)
	f.Add(`["token: x\npassword:\n  y\nend: \u0041","a\nAPI_KEY=k1\n\u0073ig=zz\nPASSWORD=p2"]`)
	f.Add(`["sig=x\"tail","{\"DB_PASSWORD\":\"hunter2\"}"]`)
	f.Add("{\"u\":\"sig=ab\\\\\\\"c\"}\nsig=ab\\\npassword: x\nsig=ab\\&t=1")
	f.Add(`[1e1000,"\u0073ig=x\n{\"password\":\"x\"}"]`)
	f.Add(`{"a":"-----BEGIN PRIVATE KEY-----","b":{"c":"-----END PRIVATE KEY-----"},"r":"{\"token\":\"t\"}"}`)
	f.Add(`{"r":"{\"k\":\"-----BEGIN PRIVATE KEY-----\\\nMII\\\"}\"}","t":"-----BEGIN PRIVATE KEY-----\`)
	f.Add("[\"-----BEGIN PRIVATE KEY-----\\nComment: \\\"x\\\" \\n\"\n]\necho \"-----BEGIN PRIVATE KEY-----\" k")
	f.Add(`"-----BEGIN PRIVATE KEY-----"MIIE-----END PRIVATE KEY-----`)
	f.Add(`{"k":"-----BEGIN PRIVATE KEY-----\ud83d\ude00x\u005d","p":"PRIVATE KEY a<b \/"}`)
	f.Add(`{"a":"<password>","b":{"c":"</password>"},"r":"{\"password\":\"hunter2\"}"}`)
	f.Add(`{"a":"<password>","b":"</password>","c":"<token>hunt`)
	f.Add("{\"\":\"<pAsswd>\",\"<token>\x00")
	f.Add(`{"x":"<secret>p\"q</secret>"}<token>v`)
	f.Add(`0 "{\"x\":\"<password>p</password> \u0067hp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"` +
		` ["<token>","t","</token>"]`)
	f.Add(`{"x":"<password>p</password> \u0067hp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","y":"<token>h\u003cx</token>"}`)
	f.Add(`{"r":"{\"h\":\"<b>x</b>\"}\u0020","s":"<password>hunter2 sig=abc<xyz"}`)
	f.Add(`LS0tLS1CRUdJTiBQ\n` + strings.Repeat("QUJD", 16))
	f.Add(`west LS0tLS1CRUdJTiB\/Q\r\n\t` + strings.Repeat(`Q\/JD`, 8) + `\nname`)
	f.Add(`{"k":"LS0tLS1CRUdJTiBQ\r\n` + strings.Repeat("QUJD", 16) + `\nname","r":"{\"k\":\"LS0tLS1CRUdJTi\\nx\"}"}`)
	f.Add("[\"LS0tLS1CRUdJTi\"\n" + strings.Repeat("QUJD", 8) + ",LS0tLS1CRUdJTi\\")
	f.Add(`got {"DB_PASSW\u004fRD":"hunter2"} {name} [1] x {"a b {"t\u006fken":"v"} {"a":NaN}`)
	f.Add(`"a\"b" x "{\"password\":\"p\"}" 5" {"r":"{\"token\":\"t\"}"} {"API_KEY":"hunt`)
	f.Add("HTTP/1.1 200 OK\r\nX: {\"a\r\n\r\n[{\"n\\u0061me\":\"API_KEY\",\"value\":\"k\"}]")
	f.Add(`{"a":"\\","b":"\"NaN","x":[NaN,-Infinity,Infinity],"DB_PASSW\u004fRD":"v"} -NaN 1NaN [Infinit`)
	f.Add(`[NaN,"a {"DB_PASSW\u004fRD":"v"} {}1NaN"b {"t\u006fken":"w"}`)
	f.Add(`"token:\b"\u0073ig=0`)
	f.Add("\"\x00\\\"pAsswd\\\":\\\"\\\"pAsswd\\\":\\\"")
	f.Add(`<token>["--token","<p`)
	f.Add(`x["--token","<token>":0`)
	f.Add("!!str \"password\": !!str 1\n- - &a token: b\n? &k\n  api_key\n: c\n? secret : d\n")
	f.Add("x: {\"token\": !!str 1, k: v}\n!!str y: {password: z}\n\"secret\":\n  !!str 2\n")
	f.Add(`{"headers":[{"key":"Content-Type","value":"a"},{"value":"b","KEY":"Cookie"},{"key":1,"value":"c"},"d"],` +
		`"HEADERS":{"Accept":["e"],"h\u0065aders":"f"}}`)
	f.Add(`{"headers":{"Accept":"a","accept":"b","X":{"y":"c"}}}{"headers":[{"key":"A","value":"d"}, "e`)
	f.Add(`{"headers":[{"key":"A","value":"b","headers":[{"key":"C","value":"d"}]},{"key":"E","value":"f`)
	f.Add(`{"headers": "a`)
	f.Add("https://u:p@h/x?a@b //c@d https:/e@f HTTPS:\\\\g:h@i x/j@k ssh:/l@m mailto:n@o git@p:q/r")
	f.Add(`{"u":"https:\/\/u:p@h\/x","v":"//a:b\u0040c","w":"\/\/d@e"} "https://f@g" <//h@i>`)
	f.Add("https://u:p\tq@codeload.github.com:443?token=x https://codeload.github.com#y")
	f.Add(signedQueryEscapedSpace)
	f.Add(signedQueryEscapedQuote)
	f.Add(signedQueryClosingQuote)
	f.Add("see https://codeload.github.com/a?note=x then https://codeload.github.com/b#y")
	f.Add(`{"u":"https://codeload.github.com/a?l=d\tx&t=o\n","v":" codeload.github.com:443/a%3Fl\u0020x"}`)
	f.Add(
		`{"u":"https://code\tload.github.com?x=1 y","v":"x@codeload.github.com#f g","w":"https://codeload%2egithub.com/a?q t"}`,
	)
	f.Add("codeload.github.com:443/a?x y")
	f.Add(`{"x":"\u002eyJfoo.eyJbar","headers":[{"key":"Authorization","value":"v1"}]}`)
	f.Add(`{"headers":[{"key":"Authorization","value":"[REDACTED:fixture-opaque]"}]}`)
	f.Add(`{"x":"\u004AKIAABCDEFGHIJKLMNOP \\\\u002eyJa.eyJb \\u0zeyJc.eyJd"} \u0000eyJe.eyJf`)

	r := redact.New()
	mcp := redact.NewMCP(auth.IsSignedRedirectHost)
	audit := redact.NewAuditText(auth.IsSignedRedirectHost)
	f.Fuzz(func(t *testing.T, s string) {
		got := r.Redact(s)
		valid := json.Valid([]byte(s))
		if valid && got != withheldUnit && !json.Valid([]byte(got)) {
			t.Fatalf("broke JSON: %q", got)
		}
		if again := r.Redact(got); again != got {
			t.Fatalf("Redact is not idempotent: first=%q second=%q", got, again)
		}
		// A fired rule must leave a labeled placeholder, never the raw secret
		// shape we seeded. Only assert on inputs we know contain a classic PAT.
		const pat = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		if strings.Contains(s, pat) && strings.Contains(got, pat) {
			t.Fatalf("classic GitHub PAT survived redaction: %q", got)
		}
		if strings.Contains(s, pat) && !strings.Contains(got, "[REDACTED:") {
			t.Fatalf("classic GitHub PAT matched but left no placeholder: %q", got)
		}

		got = mcp.Redact(s)
		if valid && got != withheldUnit && !json.Valid([]byte(got)) {
			t.Fatalf("MCP broke JSON: %q", got)
		}
		if again := mcp.Redact(got); again != got {
			t.Fatalf("MCP Redact is not idempotent: first=%q second=%q", got, again)
		}
		got = audit(s)
		if again := audit(got); again != got || valid && got != withheldUnit && !json.Valid([]byte(got)) {
			t.Fatalf("invalid or unstable audit text: first=%q second=%q", got, again)
		}
	})
}

// FuzzRedactHeader checks denylist and content redaction over arbitrary header values.
func FuzzRedactHeader(f *testing.F) {
	f.Add("Authorization", "Bearer abc")
	f.Add("Location", "https://x/o?X-Amz-Signature=deadbeefcafe&t=1")
	f.Add("X-Custom", "token=ghp_"+strings.Repeat("a", 36))
	f.Add("Content-Type", "application/json")
	f.Add("Set-Cookie", "session=topsecret; Path=/")
	f.Add("X-Config", `{"value":"h","name":"DB_PASSWORD","key":"DB_HOST"}`)

	r := redact.New()
	f.Fuzz(func(t *testing.T, name, value string) {
		h := http.Header{}
		h.Set(name, value)
		r.RedactHeader(h)

		want := r.Redact(value)
		if _, deny := redact.IsCredentialHeader(name); deny {
			want = "[REDACTED:header]"
		}
		if got := h.Get(name); got != want {
			t.Fatalf("RedactHeader(%q, %q) = %q, want %q", name, value, got, want)
		}
	})
}
