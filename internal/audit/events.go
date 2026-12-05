package audit

// Auth events.
const (
	LoginSucceeded           = "login.succeeded"
	LoginFailed              = "login.failed"
	LoginLocked              = "login.locked"
	Logout                   = "logout"
	SessionRevoked           = "session.revoked"
	TOTPEnabled              = "totp.enabled"
	TOTPDisabled             = "totp.disabled" // also emitted by the CLI (actor_type "cli")
	RecoveryCodeUsed         = "recovery_code.used"
	RecoveryCodesRegenerated = "recovery_codes.regenerated"
	PasswordChanged          = "password.changed"
)

// CLI / system events.
const (
	PasswordSet             = "password.set"
	MasterKeyRotated        = "master_key.rotated"
	MasterKeyRotationFailed = "master_key.rotation_failed"
	KeyringReloaded         = "keyring.reloaded"
	BackupCreated           = "backup.created"
	ServerStarted           = "server.started"
)

// Project / environment events.
const (
	ProjectCreated     = "project.created"
	ProjectRenamed     = "project.renamed"
	ProjectDeleted     = "project.deleted"
	EnvironmentCreated = "environment.created"
	EnvironmentRenamed = "environment.renamed"
	EnvironmentDeleted = "environment.deleted"
	EnvironmentCopied  = "environment.copied"
)

// Secret events (UI).
const (
	SecretCreated  = "secret.created"
	SecretUpdated  = "secret.updated"
	SecretRenamed  = "secret.renamed"
	SecretDeleted  = "secret.deleted"
	SecretRevealed = "secret.revealed"
	EnvImported    = "env.imported"
	EnvExported    = "env.exported"
)

// Token events.
const (
	TokenCreated = "token.created"
	TokenRevoked = "token.revoked"
	TokenDeleted = "token.deleted"
)

// Consumer events.
const (
	SecretsRead    = "secrets.read"
	TokenRejected  = "token.rejected"
	APIRateLimited = "api.rate_limited"
)

// Areas groups events for the audit log filter. Each event is in exactly one area.
var Areas = map[string][]string{
	"auth": {LoginSucceeded, LoginFailed, LoginLocked, Logout, SessionRevoked, TOTPEnabled, TOTPDisabled,
		RecoveryCodeUsed, RecoveryCodesRegenerated, PasswordChanged},
	"system": {PasswordSet, MasterKeyRotated, MasterKeyRotationFailed, KeyringReloaded, BackupCreated, ServerStarted},
	"projects": {ProjectCreated, ProjectRenamed, ProjectDeleted, EnvironmentCreated, EnvironmentRenamed,
		EnvironmentDeleted, EnvironmentCopied},
	"secrets":   {SecretCreated, SecretUpdated, SecretRenamed, SecretDeleted, SecretRevealed, EnvImported, EnvExported},
	"tokens":    {TokenCreated, TokenRevoked, TokenDeleted},
	"consumers": {SecretsRead, TokenRejected, APIRateLimited},
}

// IsFailure reports whether the event denotes a failed or rejected action.
func IsFailure(event string) bool {
	switch event {
	case LoginFailed, LoginLocked, TokenRejected, APIRateLimited, MasterKeyRotationFailed:
		return true
	}
	return false
}

func knownEvent(event string) bool {
	for _, evs := range Areas {
		for _, e := range evs {
			if e == event {
				return true
			}
		}
	}
	return false
}
