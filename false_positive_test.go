package main

import (
	"net/http"
	"strings"
	"testing"
)

// Regression tests for the atuthin.com demo scan false positives
// (docs/demo-atuthin-scan.md, 2026-12-17).

func TestFindOAuthParamsMinifiedBundleNoFalsePositives(t *testing.T) {
	// Generic state/scope words in minified JS with no OAuth context.
	bundle := `function a(e){return{state:e,scope:t}}var state:null,state:loading,state:error,state:ready;` +
		`x.scope=fn;y={scope:"row",state:"open"};state:collapsed;state:expanded;state:active;state:idle`
	if got := findOAuthParams(bundle); len(got) != 0 {
		t.Fatalf("expected no OAuth findings in minified bundle, got %+v", got)
	}
}

func TestFindOAuthParamsRealOAuthURLStillFires(t *testing.T) {
	content := `window.location="https://accounts.example.com/oauth/authorize?client_id=abc123&redirect_uri=https://app.example.com/cb&response_type=code&scope=openid%20profile&state=xyz789nonce";` +
		`var cfg={client_secret:"s3cr3tvalue"};`
	got := findOAuthParams(content)
	params := make(map[string]bool)
	for _, f := range got {
		if params[f.Parameter] {
			t.Fatalf("duplicate finding for parameter %s", f.Parameter)
		}
		params[f.Parameter] = true
	}
	for _, want := range []string{"client_id", "redirect_uri", "response_type", "scope", "state", "client_secret"} {
		if !params[want] {
			t.Errorf("expected %s finding, got %+v", want, got)
		}
	}
}

func TestFindOAuthParamsDedupesPerParameter(t *testing.T) {
	content := strings.Repeat(`https://idp.example.com/oauth/authorize?client_id=abc&state=nonce1&state=nonce2&state=nonce3 `, 3)
	count := 0
	for _, f := range findOAuthParams(content) {
		if f.Parameter == "state" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 state finding, got %d", count)
	}
}

func TestThirdPartyOnlyScripts(t *testing.T) {
	firstParty := []ScriptOriginFinding{
		{Origin: "", IsThirdParty: false, URL: "/assets/index-abc.js"},
		{Origin: "www.atuthin.com", IsThirdParty: false, URL: "https://www.atuthin.com/assets/index-abc.js"},
	}
	if got := thirdPartyOnlyScripts(firstParty); len(got) != 0 {
		t.Fatalf("first-party-only scripts must not fire, got %+v", got)
	}
	mixed := append(firstParty, ScriptOriginFinding{Origin: "cdn.example.net", IsThirdParty: true, URL: "https://cdn.example.net/lib.js"})
	got := thirdPartyOnlyScripts(mixed)
	if len(got) != 1 || got[0].Origin != "cdn.example.net" {
		t.Fatalf("expected only the third-party origin, got %+v", got)
	}
}

func TestFingerprintReactNotSvelte(t *testing.T) {
	// Bundled React app whose page text mentions Svelte (lesson content).
	body := []byte(`<div id="root" data-reactroot=""></div><script src="/assets/index-abc.js"></script>` +
		`<p>Learn Svelte, React and Vue in this course. Svelte tutorial inside.</p>` +
		`<!-- __reactFiber$abc __reactProps$abc -->`)
	techs, _, _ := fingerprintResponse(&http.Response{Header: http.Header{}}, body)
	joined := strings.Join(techs, ",")
	if !strings.Contains(joined, "React") {
		t.Errorf("expected React, got %v", techs)
	}
	if strings.Contains(joined, "Svelte") {
		t.Errorf("Svelte must not fire on bare word mention, got %v", techs)
	}
}

func TestFingerprintGenuineSvelte(t *testing.T) {
	body := []byte(`<div data-sveltekit-hydrate="abc"></div><script>__sveltekit_1a2b={}</script>`)
	techs, _, _ := fingerprintResponse(&http.Response{Header: http.Header{}}, body)
	if !strings.Contains(strings.Join(techs, ","), "Svelte") {
		t.Errorf("expected Svelte for genuine markers, got %v", techs)
	}
}
