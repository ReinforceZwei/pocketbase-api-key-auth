package apikeyauth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

// Access verbs stored on a key and accepted by the global options.
// There are no aliases: "read", "write", "all" and "get" are rejected.
const (
	AccessList   = "list"
	AccessView   = "view"
	AccessCreate = "create"
	AccessUpdate = "update"
	AccessDelete = "delete"
)

// permissionWildcard is the per-key entry used when a collection is not named.
// It is not a verb and it is not valid in the global collection map.
const permissionWildcard = "*"

// permissionsField is the apiKeys JSON column holding the per-key grant.
const permissionsField = "permissions"

// requestStoreKeyAPIKeyPermissions holds the parsed per-key grant.
// The batch API copies the request store onto each subrequest.
const requestStoreKeyAPIKeyPermissions = "apikeyauth.permissions"

type verbSet uint8

const (
	verbList verbSet = 1 << iota
	verbView
	verbCreate
	verbUpdate
	verbDelete
	verbAll = verbList | verbView | verbCreate | verbUpdate | verbDelete
)

var verbBits = map[string]verbSet{
	AccessList:   verbList,
	AccessView:   verbView,
	AccessCreate: verbCreate,
	AccessUpdate: verbUpdate,
	AccessDelete: verbDelete,
}

func (s verbSet) has(verb string) bool {
	bit, ok := verbBits[verb]
	return ok && s&bit != 0
}

func (s verbSet) contains(other verbSet) bool {
	return other&^s == 0
}

// permissionGrant is the per-key policy.
//
// inherit is true when the stored value is null: the key gets the global
// ceiling and nothing else. An explicit object never inherits; a collection
// that is neither named nor covered by "*" is denied.
type permissionGrant struct {
	inherit bool
	rules   map[string]verbSet
}

func inheritGrant() permissionGrant {
	return permissionGrant{inherit: true}
}

func denyGrant() permissionGrant {
	return permissionGrant{rules: map[string]verbSet{}}
}

// parseVerbs accepts only the five access verbs. Duplicates and aliases error.
// An empty list is a valid empty set.
func parseVerbs(verbs []string) (verbSet, error) {
	var set verbSet
	seen := make(map[string]struct{}, len(verbs))
	for _, verb := range verbs {
		bit, ok := verbBits[verb]
		if !ok {
			return 0, fmt.Errorf("unknown access %q", verb)
		}
		if _, dup := seen[verb]; dup {
			return 0, fmt.Errorf("duplicate access %q", verb)
		}
		seen[verb] = struct{}{}
		set |= bit
	}
	return set, nil
}

// parsePermissionValue interprets a permissions value.
//
// nil means inherit. An object maps a collection name, or "*", to an array of
// verbs. The arrays are stored as given: nothing is expanded or rewritten.
func parsePermissionValue(raw any) (permissionGrant, error) {
	if raw == nil {
		return inheritGrant(), nil
	}
	switch v := raw.(type) {
	case types.JSONRaw:
		return parsePermissionJSON([]byte(v))
	case []byte:
		return parsePermissionJSON(v)
	case string:
		if v == "" {
			return inheritGrant(), nil
		}
		return parsePermissionJSON([]byte(v))
	case map[string]any:
		return parsePermissionMap(v)
	default:
		return permissionGrant{}, fmt.Errorf("permissions must be an object or null")
	}
}

func parsePermissionJSON(raw []byte) (permissionGrant, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return inheritGrant(), nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return permissionGrant{}, fmt.Errorf("permissions must be an object or null")
	}
	if decoded == nil {
		return inheritGrant(), nil
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		return permissionGrant{}, fmt.Errorf("permissions must be an object or null")
	}
	return parsePermissionMap(object)
}

func parsePermissionMap(object map[string]any) (permissionGrant, error) {
	grant := permissionGrant{rules: make(map[string]verbSet, len(object))}
	for name, value := range object {
		verbs, err := parseVerbValue(value)
		if err != nil {
			return permissionGrant{}, fmt.Errorf("collection %q: %w", name, err)
		}
		grant.rules[name] = verbs
	}
	return grant, nil
}

func parseVerbValue(value any) (verbSet, error) {
	items, ok := value.([]any)
	if !ok {
		return 0, fmt.Errorf("access must be an array of %s", accessVerbList())
	}
	verbs := make([]string, len(items))
	for i, item := range items {
		verb, ok := item.(string)
		if !ok {
			return 0, fmt.Errorf("access must be an array of %s", accessVerbList())
		}
		verbs[i] = verb
	}
	return parseVerbs(verbs)
}

func accessVerbList() string {
	return AccessList + ", " + AccessView + ", " + AccessCreate + ", " + AccessUpdate + ", " + AccessDelete
}

func (cfg Config) ceiling(collectionName string) verbSet {
	if collectionName == cfg.CollectionName {
		return 0
	}
	if set, ok := cfg.CollectionAccess[collectionName]; ok {
		return set
	}
	return cfg.DefaultAccess
}

// verbsFor resolves the key grant for one collection.
// The boolean is false when the explicit object does not mention it and has no "*".
func (g permissionGrant) verbsFor(collectionName string) (verbSet, bool) {
	if g.inherit {
		return 0, false
	}
	if verbs, ok := g.rules[collectionName]; ok {
		return verbs, true
	}
	if verbs, ok := g.rules[permissionWildcard]; ok {
		return verbs, true
	}
	return 0, false
}

// allows reports whether an API key may perform verb on collection.
// The plugin collection is never allowed. A verb must be in both the key grant
// and the global ceiling; the ceiling is not used to widen a key.
func allows(cfg Config, grant permissionGrant, collection *core.Collection, verb string) bool {
	if collection == nil {
		return false
	}
	if collection.Name == cfg.CollectionName || collection.Id == cfg.CollectionID {
		return false
	}
	if !cfg.ceiling(collection.Name).has(verb) {
		return false
	}
	if grant.inherit {
		return true
	}
	granted, ok := grant.verbsFor(collection.Name)
	return ok && granted.has(verb)
}

func grantFromRecord(record *core.Record) (permissionGrant, error) {
	if record == nil {
		return denyGrant(), fmt.Errorf("missing api key record")
	}
	raw := record.GetRaw(permissionsField)
	if raw == nil {
		return inheritGrant(), nil
	}
	return parsePermissionValue(raw)
}

// validateSubmittedPermissions checks a permissions value against the global ceiling.
// A missing body field is left untouched. Null inherits. The value is not rewritten.
func validateSubmittedPermissions(app core.App, cfg Config, raw any, present bool) error {
	if !present {
		return nil
	}
	grant, err := parsePermissionValue(raw)
	if err != nil {
		return fmt.Errorf("invalid permissions: %s", err.Error())
	}
	if grant.inherit {
		return nil
	}
	for name, verbs := range grant.rules {
		if name == cfg.CollectionName || name == cfg.CollectionID {
			return fmt.Errorf("invalid permissions: collection %q cannot be granted to an API key", cfg.CollectionName)
		}
		if name == permissionWildcard {
			if !cfg.DefaultAccess.contains(verbs) {
				return fmt.Errorf("invalid permissions: %q exceeds the default access ceiling", permissionWildcard)
			}
			continue
		}
		if name == "" {
			return fmt.Errorf("invalid permissions: collection name is empty")
		}
		collection, err := app.FindCollectionByNameOrId(name)
		if err != nil || collection == nil || collection.Name != name {
			return fmt.Errorf("invalid permissions: unknown collection %q", name)
		}
		if !cfg.ceiling(collection.Name).contains(verbs) {
			return fmt.Errorf("invalid permissions: collection %q exceeds its access ceiling", name)
		}
	}
	return nil
}

func permissionDeniedMessage(verb, collection string) string {
	return fmt.Sprintf("API key is not allowed to %s collection %s.", verb, collection)
}

// denyAPIKeyCollectionAction returns nil when the key may perform verb.
// The plugin collection keeps the management error so it cannot be reopened
// by a permission entry.
func denyAPIKeyCollectionAction(e *core.RequestEvent, cfg Config, grant permissionGrant, collection *core.Collection, verb string) error {
	if collection.Name == cfg.CollectionName || collection.Id == cfg.CollectionID {
		return e.ForbiddenError(apiKeyManagementForbidden, nil)
	}
	if allows(cfg, grant, collection, verb) {
		return nil
	}
	return e.ForbiddenError(permissionDeniedMessage(verb, collection.Name), nil)
}

// requestAccess maps a record or file URL onto a collection segment and a verb.
// Unrecognised paths, including /api/batch and /api/files/token, are not matched.
func requestAccess(method, path string) (collection, verb string, ok bool) {
	path = strings.TrimSuffix(path, "/")
	const recordsPrefix = "/api/collections/"
	const filesPrefix = "/api/files/"

	if rest, found := strings.CutPrefix(path, recordsPrefix); found {
		collection, action, found := strings.Cut(rest, "/")
		if !found || collection == "" {
			return "", "", false
		}
		switch {
		case action == "records":
			switch method {
			case http.MethodGet:
				return collection, AccessList, true
			case http.MethodPost:
				return collection, AccessCreate, true
			default:
				return "", "", false
			}
		case strings.HasPrefix(action, "records/"):
			id := strings.TrimPrefix(action, "records/")
			if id == "" || strings.Contains(id, "/") {
				return "", "", false
			}
			switch method {
			case http.MethodGet:
				return collection, AccessView, true
			case http.MethodPatch:
				return collection, AccessUpdate, true
			case http.MethodDelete:
				return collection, AccessDelete, true
			default:
				return "", "", false
			}
		default:
			return "", "", false
		}
	}

	if method == http.MethodGet {
		if rest, found := strings.CutPrefix(path, filesPrefix); found {
			parts := strings.Split(rest, "/")
			if len(parts) >= 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" {
				return parts[0], AccessView, true
			}
		}
	}
	return "", "", false
}

// subscriptionAccess classifies one realtime topic.
//
// "collection" and "collection/*" are list. "collection/recordId" is view.
// A trailing "?options" object is ignored. skip is an empty topic.
// malformed is a topic that does not name a collection.
func subscriptionAccess(topic string) (collection, verb string, skip, malformed bool) {
	topic, _, _ = strings.Cut(topic, "?")
	topic = strings.TrimSpace(topic)
	if topic == "" {
		return "", "", true, false
	}
	collection, rest, hasSlash := strings.Cut(topic, "/")
	if collection == "" || strings.Contains(rest, "/") {
		return "", "", false, true
	}
	if !hasSlash || rest == "" || rest == permissionWildcard {
		return collection, AccessList, false, false
	}
	return collection, AccessView, false, false
}
