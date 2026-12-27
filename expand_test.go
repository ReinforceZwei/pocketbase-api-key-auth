package apikeyauth

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
)

func TestSubscriptionExpand(t *testing.T) {
	t.Parallel()

	if got := subscriptionExpand("posts/*"); got != "" {
		t.Fatalf("topic without options: got %q", got)
	}
	if got := subscriptionExpand(`posts/*?options={"query":{"expand":"author,team"}}`); got != "author,team" {
		t.Fatalf("expand from options: got %q", got)
	}
	if got := subscriptionExpand(`posts/abc?options={"query":{"fields":"id"}}`); got != "" {
		t.Fatalf("options without expand: got %q", got)
	}
	if got := subscriptionExpand(`posts/*?options=not-json`); got != "" {
		t.Fatalf("invalid options should be ignored, got %q", got)
	}
}

func TestExpandCollectionsWalksRelations(t *testing.T) {
	t.Parallel()

	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	posts, authors, comments := seedExpandCollections(t, app)

	got := collectionNames(expandCollections(app, posts, "author"))
	if len(got) != 1 || got[0] != "authors" {
		t.Fatalf("direct expand: got %v", got)
	}

	got = collectionNames(expandCollections(app, posts, "author.team"))
	if len(got) != 2 || got[0] != "authors" || got[1] != "teams" {
		t.Fatalf("nested expand: got %v", got)
	}

	got = collectionNames(expandCollections(app, posts, "comments_via_post"))
	if len(got) != 1 || got[0] != "comments" {
		t.Fatalf("back-relation expand: got %v", got)
	}

	got = collectionNames(expandCollections(app, posts, "comments(post)"))
	if len(got) != 1 || got[0] != "comments" {
		t.Fatalf("deprecated back-relation expand: got %v", got)
	}

	if related := expandCollections(app, posts, "missing,author.nope"); len(related) != 1 || related[0].Name != "authors" {
		t.Fatalf("unresolvable paths should stop at the last resolved collection, got %v", collectionNames(related))
	}

	if related := expandCollections(app, authors, ""); related != nil {
		t.Fatalf("empty expand should reach no collections, got %v", collectionNames(related))
	}

	_ = comments
}

func seedExpandCollections(tb testing.TB, app *tests.TestApp) (posts, authors, comments *core.Collection) {
	tb.Helper()

	teams := openCollection("teams")
	if err := app.Save(teams); err != nil {
		tb.Fatal(err)
	}

	authors = openCollection("authors")
	authors.Fields.Add(&core.RelationField{
		Name:         "team",
		CollectionId: teams.Id,
		MaxSelect:    1,
	})
	if err := app.Save(authors); err != nil {
		tb.Fatal(err)
	}

	posts = openCollection("posts")
	posts.Fields.Add(&core.RelationField{
		Name:         "author",
		CollectionId: authors.Id,
		MaxSelect:    1,
	})
	if err := app.Save(posts); err != nil {
		tb.Fatal(err)
	}

	comments = openCollection("comments")
	comments.Fields.Add(&core.RelationField{
		Name:         "post",
		CollectionId: posts.Id,
		MaxSelect:    1,
	})
	if err := app.Save(comments); err != nil {
		tb.Fatal(err)
	}

	return posts, authors, comments
}

func openCollection(name string) *core.Collection {
	collection := core.NewCollection(core.CollectionTypeBase, name)
	collection.Fields.Add(&core.TextField{Name: "title"})
	open := ""
	collection.ListRule = &open
	collection.ViewRule = &open
	collection.CreateRule = &open
	collection.UpdateRule = &open
	collection.DeleteRule = &open
	return collection
}

func collectionNames(collections []*core.Collection) []string {
	names := make([]string, len(collections))
	for i, collection := range collections {
		names[i] = collection.Name
	}
	return names
}
