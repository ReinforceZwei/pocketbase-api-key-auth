package apikeyauth

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/spf13/cast"
)

// PocketBase ignores expand segments past this depth.
const maxExpandDepth = 6

var (
	expandBackRel    = regexp.MustCompile(`^(\w+)_via_(\w+)$`)
	expandBackRelOld = regexp.MustCompile(`^(\w+)\((\w+)\)$`)
)

// requestExpandParam returns the raw ?expand value of the current request.
func requestExpandParam(e *core.RequestEvent) string {
	if e == nil || e.Request == nil || e.Request.URL == nil {
		return ""
	}
	return e.Request.URL.Query().Get("expand")
}

// enforceAPIKeyExpand requires view on every collection a resolvable expand
// path reaches. JWT requests are ignored. A path PocketBase cannot resolve is
// left alone so the existing expand behaviour stays in place.
func enforceAPIKeyExpand(e *core.RequestEvent, cfg Config, collection *core.Collection, expand string) error {
	if e == nil || e.Get(requestStoreKeyAPIKeyAuth) == nil {
		return nil
	}
	grant, ok := e.Get(requestStoreKeyAPIKeyPermissions).(permissionGrant)
	if !ok {
		grant = denyGrant()
	}
	for _, related := range expandCollections(e.App, collection, expand) {
		if err := denyAPIKeyCollectionAction(e, cfg, grant, related, AccessView); err != nil {
			return err
		}
	}
	return nil
}

// expandCollections returns the collections reached by expand, in walk order.
// Unresolvable segments stop that path without producing a collection.
func expandCollections(app core.App, start *core.Collection, expand string) []*core.Collection {
	if app == nil || start == nil || strings.TrimSpace(expand) == "" {
		return nil
	}

	seen := map[string]struct{}{}
	var related []*core.Collection
	for _, path := range strings.Split(expand, ",") {
		for _, collection := range walkExpandPath(app, start, path) {
			if _, ok := seen[collection.Id]; ok {
				continue
			}
			seen[collection.Id] = struct{}{}
			related = append(related, collection)
		}
	}
	return related
}

func walkExpandPath(app core.App, start *core.Collection, path string) []*core.Collection {
	path = strings.ReplaceAll(path, " ", "")
	path = strings.Trim(path, ".")
	if path == "" {
		return nil
	}

	current := start
	var reached []*core.Collection
	for depth := 0; path != "" && depth < maxExpandDepth; depth++ {
		segment, rest, _ := strings.Cut(path, ".")
		next, ok := resolveExpandSegment(app, current, segment)
		if !ok {
			break
		}
		reached = append(reached, next)
		current = next
		path = rest
	}
	return reached
}

// resolveExpandSegment follows one expand step: a direct relation field, or a
// back-relation in either the current or the deprecated syntax.
func resolveExpandSegment(app core.App, current *core.Collection, segment string) (*core.Collection, bool) {
	if segment == "" || current == nil {
		return nil, false
	}

	if matches := expandBackRel.FindStringSubmatch(segment); len(matches) == 3 {
		return resolveBackRelation(app, current, matches[1], matches[2])
	}
	if matches := expandBackRelOld.FindStringSubmatch(segment); len(matches) == 3 {
		return resolveBackRelation(app, current, matches[1], matches[2])
	}

	field, _ := current.Fields.GetByName(segment).(*core.RelationField)
	if field == nil {
		return nil, false
	}
	related, err := app.FindCachedCollectionByNameOrId(field.CollectionId)
	if err != nil || related == nil {
		return nil, false
	}
	return related, true
}

func resolveBackRelation(app core.App, current *core.Collection, collectionName, fieldName string) (*core.Collection, bool) {
	related, err := app.FindCachedCollectionByNameOrId(collectionName)
	if err != nil || related == nil {
		return nil, false
	}
	field, _ := related.Fields.GetByName(fieldName).(*core.RelationField)
	if field == nil || field.CollectionId != current.Id {
		return nil, false
	}
	return related, true
}

// subscriptionExpand reads expand from a realtime topic's options JSON.
// Invalid or missing options keep PocketBase's own subscribe behaviour.
func subscriptionExpand(topic string) string {
	_, rawQuery, found := strings.Cut(topic, "?")
	if !found || rawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ""
	}
	raw := values.Get("options")
	if raw == "" {
		return ""
	}

	var options struct {
		Query map[string]any `json:"query"`
	}
	if err := json.Unmarshal([]byte(raw), &options); err != nil {
		return ""
	}
	return cast.ToString(options.Query["expand"])
}
