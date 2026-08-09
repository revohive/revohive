package updater

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/iniwex5/vohive/internal/global"
	"github.com/iniwex5/vohive/pkg/logger"
	"github.com/minio/selfupdate"
	"golang.org/x/mod/semver"
)

const (
	releaseAPIBaseURL      = "https://api.github.com/repos/revohive/revohive"
	releaseMetadataTimeout = 15 * time.Second
	updateDownloadTimeout  = 2 * time.Minute
)

type releaseChannel string

const (
	stableChannel  releaseChannel = "stable"
	nightlyChannel releaseChannel = "nightly"
)

type Release struct {
	TagName    string  `json:"tag_name"`
	Name       string  `json:"name"`
	Body       string  `json:"body"`
	Prerelease bool    `json:"prerelease"`
	Assets     []Asset `json:"assets"`
}

type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type UpdateInfo struct {
	HasUpdate   bool   `json:"has_update"`
	CurrentVer  string `json:"current_version"`
	LatestVer   string `json:"latest_version"`
	ReleaseNote string `json:"release_note"`
	IsDocker    bool   `json:"is_docker"`
}

// CheckUpdate checks the release channel matching the current build.
func CheckUpdate() (*UpdateInfo, error) {
	channel := releaseChannelForVersion(global.Version)
	release, err := fetchRelease(
		&http.Client{Timeout: releaseMetadataTimeout},
		releaseAPIBaseURL,
		channel,
	)
	if err != nil {
		return nil, err
	}

	currentVersion := normalizeVersion(global.Version, channel)
	latestVersion := normalizeVersion(release.TagName, channel)

	return &UpdateInfo{
		HasUpdate:   hasNewerRelease(currentVersion, latestVersion, channel),
		CurrentVer:  currentVersion,
		LatestVer:   latestVersion,
		ReleaseNote: release.Body,
		IsDocker:    isDockerEnvironment(),
	}, nil
}

// ApplyUpdate downloads the newest binary from the current build's release
// channel and atomically replaces the running executable.
func ApplyUpdate() error {
	channel := releaseChannelForVersion(global.Version)
	client := &http.Client{Timeout: releaseMetadataTimeout}
	release, err := fetchRelease(client, releaseAPIBaseURL, channel)
	if err != nil {
		return err
	}

	targetGoarch := runtime.GOARCH
	if targetGoarch == "arm" {
		targetGoarch = "armv7"
	}

	assetName := fmt.Sprintf("vohive_%s_%s_%s", release.TagName, runtime.GOOS, targetGoarch)
	var downloadURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			downloadURL = asset.BrowserDownloadURL
			break
		}
	}
	if downloadURL == "" {
		return fmt.Errorf("release %s has no asset %s", release.TagName, assetName)
	}

	logger.Info("开始下载更新", "url", downloadURL)
	downloadClient := &http.Client{Timeout: updateDownloadTimeout}
	downloadResponse, err := downloadClient.Get(downloadURL)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer downloadResponse.Body.Close()
	if downloadResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("download update: unexpected HTTP status %s", downloadResponse.Status)
	}

	if err := selfupdate.Apply(downloadResponse.Body, selfupdate.Options{}); err != nil {
		if rollbackErr := selfupdate.RollbackError(err); rollbackErr != nil {
			return fmt.Errorf("update failed and rollback failed: %v, original error: %w", rollbackErr, err)
		}
		return fmt.Errorf("update failed: %w", err)
	}

	logger.Info("应用更新成功，正在准备重启...")
	go func() {
		time.Sleep(2 * time.Second)
		logger.Info("进程发出关闭信号以应用更新")
		if process, err := os.FindProcess(os.Getpid()); err == nil {
			_ = process.Signal(syscall.SIGTERM)
			return
		}
		os.Exit(0)
	}()

	return nil
}

func fetchRelease(client *http.Client, apiBaseURL string, channel releaseChannel) (*Release, error) {
	endpoint := strings.TrimRight(apiBaseURL, "/") + "/releases/latest"
	if channel == nightlyChannel {
		endpoint = strings.TrimRight(apiBaseURL, "/") + "/releases?per_page=100"
	}

	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create release request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "ReVoHive-Updater")

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("request GitHub releases: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("request GitHub releases: unexpected HTTP status %s", response.Status)
	}

	if channel == stableChannel {
		var release Release
		if err := json.NewDecoder(response.Body).Decode(&release); err != nil {
			return nil, fmt.Errorf("decode stable release: %w", err)
		}
		return &release, nil
	}

	var releases []Release
	if err := json.NewDecoder(response.Body).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode nightly releases: %w", err)
	}
	for i := range releases {
		if releases[i].Prerelease && strings.HasPrefix(releases[i].TagName, "nightly-") {
			return &releases[i], nil
		}
	}
	return nil, fmt.Errorf("no nightly release is available")
}

func releaseChannelForVersion(version string) releaseChannel {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if strings.HasPrefix(version, "nightly-") {
		return nightlyChannel
	}
	return stableChannel
}

func normalizeVersion(version string, channel releaseChannel) string {
	version = strings.TrimSpace(version)
	if channel == nightlyChannel {
		return strings.TrimPrefix(version, "v")
	}
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

func hasNewerRelease(currentVersion, latestVersion string, channel releaseChannel) bool {
	if channel == nightlyChannel {
		return currentVersion != latestVersion
	}
	if semver.IsValid(currentVersion) && semver.IsValid(latestVersion) {
		return semver.Compare(currentVersion, latestVersion) < 0
	}
	return currentVersion != latestVersion
}

func isDockerEnvironment() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}
