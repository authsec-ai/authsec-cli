package events

import "regexp"

var (
	sensitiveRE = regexp.MustCompile(`(?i)(/\.ssh/|/\.aws/|/\.kube/|/\.azure/|/\.config/gcloud/|/\.docker/config\.json$|/\.netrc$|/\.git-credentials$|/\.npmrc$|/\.pypirc$|(^|/)\.env(\.[^/]*)?$|/etc/shadow$|/etc/sudoers|\.pem$|\.p12$|\.pfx$|\.key$|/id_(rsa|ecdsa|ed25519)|/\.gnupg/|/\.password-store/|/\.vault-token$|/\.terraform\.d/credentials|/\.config/gh/hosts\.yml$|/\.claude/\.credentials\.json$|/\.codex/auth\.json$)`)
	// notCredentialRE are caches inside a credential directory: kubectl
	// keeps the API's resource listings under ~/.kube/cache and
	// ~/.kube/http-cache, next to the kubeconfigs but holding none of
	// their secrets.
	notCredentialRE = regexp.MustCompile(`(?i)/\.kube/(cache|http-cache)/`)
)

// SensitivePath reports whether a path holds credentials or keys. The daemon
// marks file records with it; readers of the log check a marked record
// again, so a path the daemon once marked by mistake stops being reported.
func SensitivePath(path string) bool {
	return sensitiveRE.MatchString(path) && !notCredentialRE.MatchString(path)
}
