package apikeyauth

import (
	"net/http"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestParseVerbsRejectsAliasesAndDuplicates(t *testing.T) {
	t.Parallel()

	set, err := parseVerbs([]string{AccessList, AccessView, AccessCreate, AccessUpdate, AccessDelete})
	if err != nil {
		t.Fatal(err)
	}
	if set != verbAll {
		t.Fatalf("expected every verb, got %b", set)
	}

	for _, verb := range []string{"read", "write", "all", "get", "put"} {
		if _, err := parseVerbs([]string{verb}); err == nil {
			t.Errorf("expected alias %q to be rejected", verb)
		}
	}
	if _, err := parseVerbs([]string{AccessList, AccessList}); err == nil {
		t.Fatal("expected a duplicate verb to be rejected")
	}
	set, err = parseVerbs(nil)
	if err != nil || set != 0 {
		t.Fatalf("empty list should be an empty set, got %b, %v", set, err)
	}
}

func TestParsePermissionValue(t *testing.T) {
	t.Parallel()

	grant, err := parsePermissionValue(nil)
	if err != nil || !grant.inherit {
		t.Fatalf("nil should inherit, got %+v, %v", grant, err)
	}
	grant, err = parsePermissionValue([]byte("null"))
	if err != nil || !grant.inherit {
		t.Fatalf("json null should inherit, got %+v, %v", grant, err)
	}

	grant, err = parsePermissionValue(map[string]any{})
	if err != nil || grant.inherit {
		t.Fatalf("empty object should deny every collection, got %+v, %v", grant, err)
	}
	if _, ok := grant.verbsFor("posts"); ok {
		t.Fatal("empty object should not grant posts")
	}

	grant, err = parsePermissionValue(map[string]any{
		"*":     []any{AccessView},
		"posts": []any{AccessList},
		"logs":  []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	posts, ok := grant.verbsFor("posts")
	if !ok || !posts.has(AccessList) || posts.has(AccessView) {
		t.Fatalf("named entry should replace *, got %b ok=%v", posts, ok)
	}
	logs, ok := grant.verbsFor("logs")
	if !ok || logs != 0 {
		t.Fatalf("empty array should deny logs, got %b ok=%v", logs, ok)
	}
	users, ok := grant.verbsFor("users")
	if !ok || !users.has(AccessView) || users.has(AccessList) {
		t.Fatalf("* should apply to users, got %b ok=%v", users, ok)
	}

	if _, err := parsePermissionValue(map[string]any{"posts": []any{"read"}}); err == nil {
		t.Fatal("expected alias to be rejected")
	}
	if _, err := parsePermissionValue([]any{AccessList}); err == nil {
		t.Fatal("expected a top-level array to be rejected")
	}
}

func TestAllowsIntersectsCeiling(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	WithCollectionAccess("posts", AccessList)(&cfg)
	posts := core.NewCollection(core.CollectionTypeBase, "posts")
	users := core.NewCollection(core.CollectionTypeBase, "users")
	keys := core.NewCollection(core.CollectionTypeBase, cfg.CollectionName, cfg.CollectionID)

	if !allows(cfg, inheritGrant(), posts, AccessList) {
		t.Fatal("inherit should allow list inside the posts ceiling")
	}
	if allows(cfg, inheritGrant(), posts, AccessCreate) {
		t.Fatal("inherit must not widen the posts ceiling")
	}
	if !allows(cfg, inheritGrant(), users, AccessDelete) {
		t.Fatal("users should keep the default ceiling")
	}
	if allows(cfg, inheritGrant(), keys, AccessList) {
		t.Fatal("the apiKeys collection is never allowed")
	}

	narrow, err := parsePermissionValue(map[string]any{"posts": []any{AccessList}})
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, narrow, posts, AccessList) || allows(cfg, narrow, users, AccessView) {
		t.Fatal("an explicit object without * should only allow the named collection")
	}
}

func TestRequestAndSubscriptionAccess(t *testing.T) {
	t.Parallel()

	cases := []struct {
		method, path, collection, verb string
		ok                             bool
	}{
		{http.MethodGet, "/api/collections/posts/records", "posts", AccessList, true},
		{http.MethodGet, "/api/collections/posts/records/abc", "posts", AccessView, true},
		{http.MethodPost, "/api/collections/posts/records", "posts", AccessCreate, true},
		{http.MethodPatch, "/api/collections/posts/records/abc", "posts", AccessUpdate, true},
		{http.MethodDelete, "/api/collections/posts/records/abc/", "posts", AccessDelete, true},
		{http.MethodGet, "/api/files/posts/abc/a.png", "posts", AccessView, true},
		{http.MethodPost, "/api/batch", "", "", false},
		{http.MethodPost, "/api/files/token", "", "", false},
		{http.MethodPost, "/api/collections/users/auth-refresh", "", "", false},
	}
	for _, tc := range cases {
		collection, verb, ok := requestAccess(tc.method, tc.path)
		if ok != tc.ok || collection != tc.collection || verb != tc.verb {
			t.Errorf("%s %s: got %q %q %v", tc.method, tc.path, collection, verb, ok)
		}
	}

	collection, verb, skip, malformed := subscriptionAccess("posts/*?options=1")
	if skip || malformed || collection != "posts" || verb != AccessList {
		t.Fatalf("wildcard topic: %q %q skip=%v bad=%v", collection, verb, skip, malformed)
	}
	collection, verb, skip, malformed = subscriptionAccess("posts/abc")
	if skip || malformed || collection != "posts" || verb != AccessView {
		t.Fatalf("record topic: %q %q", collection, verb)
	}
	_, verb, skip, malformed = subscriptionAccess("posts")
	if skip || malformed || verb != AccessList {
		t.Fatalf("deprecated topic should be list, got %q", verb)
	}
	_, _, skip, malformed = subscriptionAccess("  ")
	if !skip || malformed {
		t.Fatal("blank topic should be skipped")
	}
	_, _, skip, malformed = subscriptionAccess("posts/abc/extra")
	if skip || !malformed {
		t.Fatal("extra segment should be malformed")
	}
}

func TestValidateConfigAccess(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	WithDefaultAccess("read")(&cfg)
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected an alias in the default ceiling to be rejected")
	}

	cfg = DefaultConfig()
	WithCollectionAccess("*", AccessList)(&cfg)
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected * to be rejected as a global collection name")
	}

	cfg = DefaultConfig()
	WithCollectionAccess(cfg.CollectionName, AccessList)(&cfg)
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected the apiKeys collection to be rejected")
	}
}
