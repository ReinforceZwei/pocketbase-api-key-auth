package apikeyauth

import (
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

// apiKeyAuthEndpointForbidden is returned when a valid API key calls an auth
// endpoint that would mint a JWT or change the account. These stay blocked
// even if collection permissions are added later: auth-refresh and auth-with-*
// issue a token that can manage keys, request-email-change mutates the
// identity, and impersonate mints a token for another record.
const apiKeyAuthEndpointForbidden = "API keys cannot call this auth endpoint. Authenticate with a JWT auth token."

// blockedAPIKeyAuthPath reports whether path is an auth endpoint an API key
// must never call. The collection segment may be a name or an id.
// Query strings are not part of URL.Path, so they do not affect the match.
func blockedAPIKeyAuthPath(path string) bool {
	path = strings.TrimSuffix(path, "/")
	const prefix = "/api/collections/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	rest := strings.TrimPrefix(path, prefix)
	_, action, ok := strings.Cut(rest, "/")
	if !ok || action == "" {
		return false
	}
	switch {
	case action == "auth-refresh":
		return true
	case strings.HasPrefix(action, "auth-with-"):
		return true
	case action == "request-email-change":
		return true
	case action == "impersonate" || strings.HasPrefix(action, "impersonate/"):
		return true
	default:
		return false
	}
}

// requestStoreKeyAPIKeyAuth marks a request authenticated by an API key.
// Key-management hooks refuse the request when this is set.
//
// A store flag is used instead of @request.context: the batch API overwrites
// RequestEventKeyInfoContext on each subrequest, but copies the rest of the
// store via SetAll, so the flag still reaches the record hooks.
const requestStoreKeyAPIKeyAuth = "apikeyauth"

// apiKeyAuthMiddleware is the global middleware that checks for an API key
// on every request and authenticates the user if a valid key is found.
//
// It runs after PocketBase's built-in JWT auth middleware. If e.Auth is already
// set (by JWT), it does nothing. If no API key header is present, it does nothing.
// Invalid/expired/disabled keys are silently skipped — downstream RequireAuth
// middleware decides whether to return 401.
func apiKeyAuthMiddleware(app core.App, cfg Config) func(e *core.RequestEvent) error {
	return func(e *core.RequestEvent) error {
		// Skip if already authenticated by JWT or other means
		if e.Auth != nil {
			return e.Next()
		}

		rawKey := e.Request.Header.Get(cfg.HeaderName)
		if rawKey == "" {
			return e.Next()
		}

		// Quick prefix check to reject obviously invalid keys early
		if !strings.HasPrefix(rawKey, cfg.KeyPrefix) {
			app.Logger().Debug("api key rejected: invalid prefix",
				"prefix", cfg.KeyPrefix)
			return e.Next()
		}

		// Hash the incoming key and look up by hash
		keyHash := security.SHA256(rawKey)
		keyRecord, err := app.FindFirstRecordByData(cfg.CollectionName, "key_hash", keyHash)
		if err != nil {
			app.Logger().Debug("api key not found or invalid", "error", err)
			return e.Next()
		}

		// Check if key is disabled (revoked)
		if keyRecord.GetBool("disabled") {
			app.Logger().Debug("api key is disabled (revoked)",
				"keyId", keyRecord.Id)
			return e.Next()
		}

		// Check expiry
		expiresAt := keyRecord.GetDateTime("expires_at")
		if !expiresAt.IsZero() {
			now, _ := types.ParseDateTime(time.Now())
			if expiresAt.Before(now) {
				app.Logger().Debug("api key has expired",
					"keyId", keyRecord.Id)
				return e.Next()
			}
		}

		// Resolve the associated user
		userId := keyRecord.GetString("user")
		userRecord, err := app.FindRecordById("users", userId)
		if err != nil {
			app.Logger().Debug("api key user not found",
				"error", err, "userId", userId)
			return e.Next()
		}

		// Refuse before setting e.Auth. An invalid or absent key never reaches
		// here, so password login and other auth flows still work when the
		// header does not authenticate.
		if blockedAPIKeyAuthPath(e.Request.URL.Path) {
			app.Logger().Debug("api key rejected: auth endpoint",
				"path", e.Request.URL.Path, "keyId", keyRecord.Id)
			return e.ForbiddenError(apiKeyAuthEndpointForbidden, nil)
		}

		grant, err := grantFromRecord(keyRecord)
		if err != nil {
			app.Logger().Debug("api key permissions are invalid; denying collection access",
				"error", err, "keyId", keyRecord.Id)
			grant = denyGrant()
		}
		if collectionName, verb, ok := requestAccess(e.Request.Method, e.Request.URL.Path); ok {
			collection, findErr := app.FindCachedCollectionByNameOrId(collectionName)
			if findErr == nil && collection != nil {
				if err := denyAPIKeyCollectionAction(e, cfg, grant, collection, verb); err != nil {
					return err
				}
			}
		}

		e.Set(requestStoreKeyAPIKeyPermissions, grant)
		e.Auth = userRecord
		e.Set(requestStoreKeyAPIKeyAuth, keyRecord.Id)
		return e.Next()
	}
}
