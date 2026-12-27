// Package apikeyauth provides API key authentication for PocketBase.
//
// Register the plugin with a PocketBase app to add API key support:
//
//	apikeyauth.Register(app)
//	apikeyauth.Register(app, apikeyauth.WithKeyPrefix("myapp_"))
package apikeyauth

import (
	"fmt"
	"log"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// Config holds all customizable settings for the plugin.
// All fields are optional — defaults are applied via [DefaultConfig].
type Config struct {
	// CollectionName is the name of the collection that stores API keys.
	// Default: "apiKeys"
	CollectionName string

	// CollectionID is the stable ID for the apiKeys collection.
	// Changing this after initial deployment is NOT recommended.
	// Default: "pbc_apikeys_plugin"
	CollectionID string

	// HeaderName is the HTTP header to read the API key from.
	// Default: "X-API-Key"
	HeaderName string

	// KeyPrefix is prepended to every generated API key.
	// Must be 3–8 alphanumeric characters + trailing underscore.
	// Default: "pbk_"
	KeyPrefix string

	// KeyLength is the number of random characters in the key (after the prefix).
	// Uses [security.RandomString] — result matches [A-Za-z0-9]+.
	// Default: 43 (combined with "pbk_" gives ~47 chars)
	KeyLength int

	// MaxKeysPerUser limits how many active keys a single user can have.
	// 0 = unlimited. Default: 0
	MaxKeysPerUser int

	// DefaultAccess is the ceiling for collections not named in CollectionAccess.
	// Default: list, view, create, update and delete.
	// An empty set denies every collection that has no explicit ceiling.
	DefaultAccess verbSet

	// CollectionAccess replaces DefaultAccess for one collection name.
	// An empty set denies that collection. "*" is not a valid name.
	CollectionAccess map[string]verbSet

	// AllowProtectedFiles controls whether an API key may download protected
	// files and mint file tokens. Default: false. Unprotected files still
	// follow the key's view permission. JWT file-token behaviour is unchanged.
	AllowProtectedFiles bool

	configErr error
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		CollectionName:      "apiKeys",
		CollectionID:        "pbc_apikeys_plugin",
		HeaderName:          "X-API-Key",
		KeyPrefix:           "pbk_",
		KeyLength:           43,
		MaxKeysPerUser:      0,
		DefaultAccess:       verbAll,
		CollectionAccess:    map[string]verbSet{},
		AllowProtectedFiles: false,
	}
}

// Option is a functional option for configuring the plugin.
type Option func(*Config)

// WithCollectionName overrides the collection name.
func WithCollectionName(name string) Option {
	return func(c *Config) { c.CollectionName = name }
}

// WithCollectionID overrides the collection ID.
func WithCollectionID(id string) Option {
	return func(c *Config) { c.CollectionID = id }
}

// WithHeaderName overrides the header used to pass the API key.
func WithHeaderName(name string) Option {
	return func(c *Config) { c.HeaderName = name }
}

// WithKeyPrefix overrides the key prefix (e.g. "myapp_").
func WithKeyPrefix(prefix string) Option {
	return func(c *Config) { c.KeyPrefix = prefix }
}

// WithKeyLength sets the random character length of the generated key.
func WithKeyLength(length int) Option {
	return func(c *Config) { c.KeyLength = length }
}

// WithMaxKeysPerUser limits how many active keys a user can create.
func WithMaxKeysPerUser(max int) Option {
	return func(c *Config) { c.MaxKeysPerUser = max }
}

// WithAllowProtectedFiles allows or disallows API keys from downloading
// protected files and from minting file tokens. The default is false.
func WithAllowProtectedFiles(allow bool) Option {
	return func(c *Config) { c.AllowProtectedFiles = allow }
}

// WithDefaultAccess replaces the ceiling used for collections without an
// explicit [WithCollectionAccess] entry. The verbs are list, view, create,
// update and delete. Calling it with no verbs denies those collections.
func WithDefaultAccess(verbs ...string) Option {
	return func(c *Config) {
		set, err := parseVerbs(verbs)
		if err != nil {
			c.configErr = fmt.Errorf("default access: %w", err)
			return
		}
		c.DefaultAccess = set
	}
}

// WithCollectionAccess sets the ceiling for one collection name.
// It replaces any previous ceiling for that name, including the default.
// An empty verb list denies the collection. The name must not be "*".
func WithCollectionAccess(name string, verbs ...string) Option {
	return func(c *Config) {
		if c.CollectionAccess == nil {
			c.CollectionAccess = map[string]verbSet{}
		}
		set, err := parseVerbs(verbs)
		if err != nil {
			c.configErr = fmt.Errorf("collection access %q: %w", name, err)
			return
		}
		if name == "" || name == permissionWildcard {
			c.configErr = fmt.Errorf("collection access name %q is invalid; use WithDefaultAccess for the default ceiling", name)
			return
		}
		c.CollectionAccess[name] = set
	}
}

// Register wires the plugin into a PocketBase app.
// Must be called once before app.Start().
// Accepts zero or more functional [Option] arguments.
func Register(app core.App, opts ...Option) {
	cfg := DefaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	if err := validateConfig(cfg); err != nil {
		log.Fatalf("apikeyauth: invalid config: %v", err)
	}

	// OnBootstrap: ensure the apiKeys collection exists / is migrated
	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		return ensureCollection(app, cfg)
	})

	// OnServe: authenticate requests carrying an API key header
	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		// Global middleware — runs on every request, checks for API key
		se.Router.BindFunc(apiKeyAuthMiddleware(app, cfg))

		return se.Next()
	})

	// Key CRUD is handled by the built-in Record API endpoints, intercepted
	// with PocketBase's request hooks — see registerRequestHooks.
	registerRequestHooks(app, cfg)
}

// validateConfig checks that the plugin configuration is safe and valid.
func validateConfig(cfg Config) error {
	if err := validateKeyPrefix(cfg.KeyPrefix); err != nil {
		return fmt.Errorf("key prefix: %w", err)
	}
	if cfg.KeyLength < MinKeyLength {
		return fmt.Errorf("key length must be at least %d, got %d", MinKeyLength, cfg.KeyLength)
	}
	if cfg.configErr != nil {
		return cfg.configErr
	}
	if _, ok := cfg.CollectionAccess[cfg.CollectionName]; ok {
		return fmt.Errorf("collection access cannot grant %q", cfg.CollectionName)
	}
	if _, ok := cfg.CollectionAccess[permissionWildcard]; ok {
		return fmt.Errorf("collection access cannot use %q; use WithDefaultAccess", permissionWildcard)
	}
	return nil
}
