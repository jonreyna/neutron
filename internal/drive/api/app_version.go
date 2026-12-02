package api

import (
	"fmt"
	"runtime/debug"
	"strings"
)

const (
	// appVersionPrefix is Proton's required prefix and registered personal
	// client name for neutron (lowercase letters and underscores only).
	appVersionPrefix = "external-drive-jonreyna_neutron"
	// defaultVersion is used when no release version was stamped at build.
	defaultVersion = "0.0.0"
	// channelStable is Proton's stable release channel identifier.
	channelStable = "stable"
	// channelBeta is Proton's beta release channel identifier.
	channelBeta = "beta"
	// channelAlpha is Proton's alpha release channel identifier.
	channelAlpha = "alpha"
	// defaultRevision is used when VCS metadata is unavailable.
	defaultRevision = "dev"
	// shortRevisionLen is the short git commit prefix length in headers.
	shortRevisionLen = 8
)

// AppVersion formats the x-pm-appversion header required by Proton's
// third-party client guidelines:
//
//	external-drive-jonreyna_neutron@<version>-<channel>+<revision>
//
// Empty version, channel, or revision arguments fall back to safe defaults
// ("0.0.0", "alpha", and "dev"). An unknown channel falls back to "alpha".
func AppVersion(version, channel, revision string) string {

	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if ver == "" {
		ver = defaultVersion
	}

	ch := normalizeChannel(channel)

	rev := strings.TrimSpace(revision)
	if len(rev) > shortRevisionLen {
		rev = rev[:shortRevisionLen]
	}

	if rev == "" {
		rev = defaultRevision
	}

	return fmt.Sprintf("%s@%s-%s+%s", appVersionPrefix, ver, ch, rev)
}

// DefaultAppVersion builds the x-pm-appversion header from the binary's
// embedded [debug.BuildInfo] metadata.
func DefaultAppVersion() string {

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return AppVersion("", "", "")
	}

	return appVersionFromBuildInfo(info)
}

// appVersionFromBuildInfo extracts version, channel, and short git revision
// from info so tests can exercise build-info parsing directly.
func appVersionFromBuildInfo(info *debug.BuildInfo) string {

	var version, revision string

	if info != nil {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}

		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				revision = setting.Value
			}
		}
	}

	channel := channelAlpha
	if ver, pre, found := strings.Cut(version, "-"); found {
		version = ver
		channel = pre
	}

	return AppVersion(version, channel, revision)
}

// normalizeChannel maps channel to one of Proton's allowed channels
// ("stable", "beta", or "alpha"), defaulting to "alpha".
func normalizeChannel(channel string) string {

	switch strings.ToLower(strings.TrimSpace(channel)) {
	case channelStable:
		return channelStable
	case channelBeta:
		return channelBeta
	case channelAlpha:
		return channelAlpha
	default:
		return channelAlpha
	}
}
