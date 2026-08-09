package updater

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReleaseChannelForVersion(t *testing.T) {
	tests := []struct {
		version string
		want    releaseChannel
	}{
		{version: "v1.6.0", want: stableChannel},
		{version: "dev", want: stableChannel},
		{version: "nightly-20260809-abcdef0", want: nightlyChannel},
		{version: "vnightly-20260809-abcdef0", want: nightlyChannel},
	}

	for _, test := range tests {
		if got := releaseChannelForVersion(test.version); got != test.want {
			t.Fatalf("releaseChannelForVersion(%q) = %q, want %q", test.version, got, test.want)
		}
	}
}

func TestHasNewerRelease(t *testing.T) {
	tests := []struct {
		name    string
		current string
		latest  string
		channel releaseChannel
		want    bool
	}{
		{name: "stable upgrade", current: "v1.5.5", latest: "v1.6.0", channel: stableChannel, want: true},
		{name: "stable downgrade", current: "v1.6.0", latest: "v1.5.5", channel: stableChannel, want: false},
		{name: "same nightly", current: "nightly-20260809-abcdef0", latest: "nightly-20260809-abcdef0", channel: nightlyChannel, want: false},
		{name: "new nightly", current: "nightly-20260808-abcdef0", latest: "nightly-20260809-1234567", channel: nightlyChannel, want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasNewerRelease(test.current, test.latest, test.channel); got != test.want {
				t.Fatalf("hasNewerRelease(%q, %q, %q) = %t, want %t", test.current, test.latest, test.channel, got, test.want)
			}
		})
	}
}

func TestFetchReleaseChannels(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/releases/latest":
			_, _ = response.Write([]byte(`{"tag_name":"v1.6.0","prerelease":false}`))
		case "/releases":
			_, _ = response.Write([]byte(`[
				{"tag_name":"v1.6.0","prerelease":false},
				{"tag_name":"nightly-20260809-abcdef0","prerelease":true}
			]`))
		default:
			http.NotFound(response, request)
		}
	}))
	defer server.Close()

	stable, err := fetchRelease(server.Client(), server.URL, stableChannel)
	if err != nil {
		t.Fatalf("fetch stable release: %v", err)
	}
	if stable.TagName != "v1.6.0" {
		t.Fatalf("stable tag = %q, want v1.6.0", stable.TagName)
	}

	nightly, err := fetchRelease(server.Client(), server.URL, nightlyChannel)
	if err != nil {
		t.Fatalf("fetch nightly release: %v", err)
	}
	if nightly.TagName != "nightly-20260809-abcdef0" {
		t.Fatalf("nightly tag = %q, want nightly-20260809-abcdef0", nightly.TagName)
	}
}
