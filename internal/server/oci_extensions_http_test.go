package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"private-registry/internal/oci"
	"private-registry/internal/repositories"
)

func TestOCIBlobMountPrivateSources(t *testing.T) {
	f := newOCIHTTPFixture(t)
	ctx := context.Background()
	source := f.createRepository(t, "source")
	sourceWrite, _ := f.tokens(t, f.owner, source)
	payload := []byte("private source blob")
	digest := f.pushBlob(t, source, sourceWrite, payload)
	dest := f.name(f.repository, "team/destination")
	src := strings.TrimPrefix(f.name(source, "team/source"), "/v2/")
	mount := func(from, digest string) string {
		query := url.Values{"mount": {digest}, "from": {from}}
		return dest + "/blobs/uploads/?" + query.Encode()
	}
	if got := f.do(http.MethodPost, mount(src, digest), f.read, "", nil); got.Code != http.StatusForbidden {
		t.Fatalf("mount using read token: %d", got.Code)
	}
	if got := f.do(http.MethodPost, mount(src, "bad"), f.write, "", nil); got.Code != http.StatusBadRequest {
		t.Fatalf("mount invalid digest: %d", got.Code)
	}
	assertFallback := func(from, digest string) {
		t.Helper()
		got := f.do(http.MethodPost, mount(from, digest), f.write, "", nil)
		location := got.Header().Get("Location")
		if got.Code != http.StatusAccepted || !strings.HasPrefix(location, dest+"/blobs/uploads/") || got.Header().Get("Docker-Content-Digest") != "" || got.Body.Len() != 0 {
			t.Fatalf("mount fallback: status=%d headers=%v body=%s", got.Code, got.Header(), got.Body)
		}
		if canceled := f.do(http.MethodDelete, location, f.write, "", nil); canceled.Code != http.StatusNoContent {
			t.Fatalf("cancel fallback: %d", canceled.Code)
		}
	}
	assertFallback(f.workspace+"/"+uuid.NewString()+"/app", digest)
	assertFallback(uuid.NewString()+"/"+source+"/app", digest)
	assertFallback("https://other.invalid/"+src, digest)
	assertFallback(src, ociDigest([]byte("absent")))
	if _, err := f.repositoryService.SetOCIReviewPolicy(ctx, f.owner, f.workspace, source, 0, true); err != nil {
		t.Fatal(err)
	}
	assertFallback(src, digest)
	hidden := f.do(http.MethodGet, dest+"/blobs/"+digest, f.read, "", nil)
	if hidden.Code != http.StatusNotFound {
		t.Fatalf("failed mounts exposed blob: %d", hidden.Code)
	}
	if _, err := f.repositoryService.SetOCIReviewPolicy(ctx, f.owner, f.workspace, source, 1, false); err != nil {
		t.Fatal(err)
	}
	if err := f.repositoryService.RevokeRepositoryRole(ctx, f.owner, f.workspace, source, f.owner, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	assertFallback(src, digest)
	if _, err := f.repositoryService.GrantRepositoryRole(ctx, f.owner, f.workspace, source, f.owner, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := f.do(http.MethodPost, mount(src, digest), f.write, "", nil)
		if got.Code != http.StatusCreated || got.Header().Get("Location") != dest+"/blobs/"+digest ||
			got.Header().Get("Docker-Content-Digest") != digest || got.Header().Get("Docker-Upload-UUID") != "" {
			t.Fatalf("successful mount: status=%d headers=%v body=%s", got.Code, got.Header(), got.Body)
		}
	}
	if got := f.do(http.MethodGet, dest+"/blobs/"+digest, f.read, "", nil); got.Code != http.StatusOK || got.Body.String() != string(payload) {
		t.Fatalf("mounted blob: status=%d body=%s", got.Code, got.Body)
	}
	if _, err := f.repositoryService.SetOCIReviewPolicy(ctx, f.owner, f.workspace, f.repository, 0, true); err != nil {
		t.Fatal(err)
	}
	if got := f.do(http.MethodGet, dest+"/blobs/"+digest, f.read, "", nil); got.Code != http.StatusNotFound {
		t.Fatalf("mount bypassed destination review: %d", got.Code)
	}
	if got := f.do(http.MethodHead, dest+"/blobs/"+digest, f.write, "", nil); got.Code != http.StatusOK {
		t.Fatalf("mounted blob is not available to publisher: %d", got.Code)
	}
}

func TestOCIReferrersPrivateRepositoryAndFiltering(t *testing.T) {
	f := newOCIHTTPFixture(t)
	ctx := context.Background()
	image := f.name(f.repository, "team/app")
	subject := ociDigest([]byte("subject may be published later"))
	path := image + "/referrers/" + subject
	artifactType := "application/vnd.example.signature"
	doc := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[],"subject":{"mediaType":%q,"digest":%q,"size":30},"artifactType":%q,"annotations":{"example":"signed"}}`,
		oci.MediaTypeOCIIndex, oci.MediaTypeOCIManifest, subject, artifactType))
	digest := ociDigest(doc)
	if got := f.do(http.MethodPut, image+"/manifests/"+digest, f.write, oci.MediaTypeOCIIndex, doc); got.Code != http.StatusCreated || got.Header().Get("OCI-Subject") != subject {
		t.Fatalf("publish referrer: status=%d headers=%v body=%s", got.Code, got.Header(), got.Body)
	}
	checkIndex := func(path, token string, count int) []oci.Referrer {
		t.Helper()
		got := f.do(http.MethodGet, path, token, "", nil)
		var index struct {
			SchemaVersion int            `json:"schemaVersion"`
			MediaType     string         `json:"mediaType"`
			Manifests     []oci.Referrer `json:"manifests"`
		}
		if got.Code != http.StatusOK || got.Header().Get("Content-Type") != oci.MediaTypeOCIIndex || got.Header().Get("Cache-Control") != "private, no-store" ||
			json.Unmarshal(got.Body.Bytes(), &index) != nil || index.SchemaVersion != 2 || index.MediaType != oci.MediaTypeOCIIndex || index.Manifests == nil || len(index.Manifests) != count {
			t.Fatalf("referrers: status=%d headers=%v body=%s", got.Code, got.Header(), got.Body)
		}
		if strings.Contains(path, "?artifactType=") && got.Header().Get("OCI-Filters-Applied") != "artifactType" {
			t.Fatal("missing OCI-Filters-Applied")
		}
		return index.Manifests
	}
	ref := checkIndex(path+"?artifactType="+url.QueryEscape(artifactType), f.read, 1)[0]
	if ref.Digest != digest || ref.MediaType != oci.MediaTypeOCIIndex || ref.Size != len(doc) || ref.ArtifactType != artifactType || ref.Annotations["example"] != "signed" {
		t.Fatalf("descriptor: %+v", ref)
	}
	checkIndex(path+"?artifactType=application%2Fother", f.read, 0)
	other := f.createRepository(t, "other")
	_, otherRead := f.tokens(t, f.owner, other)
	checkIndex(f.name(other, "team/app")+"/referrers/"+subject, otherRead, 0)
	for _, token := range []string{"", otherRead} {
		if got := f.do(http.MethodGet, path, token, "", nil); got.Code != http.StatusUnauthorized {
			t.Fatalf("unauthorized discovery: %d", got.Code)
		}
	}
	if got := f.do(http.MethodGet, image+"/referrers/invalid", f.read, "", nil); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid digest in discovery: %d", got.Code)
	}
	invalidSubject := []byte(strings.ReplaceAll(string(doc), subject, "not-a-digest"))
	if got := f.do(http.MethodPut, image+"/manifests/invalid", f.write, oci.MediaTypeOCIIndex, invalidSubject); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid OCI subject: %d", got.Code)
	}
	if err := f.repositoryService.RevokeRepositoryRole(ctx, f.owner, f.workspace, f.repository, f.owner, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	if got := f.do(http.MethodGet, path, f.write, "", nil); got.Code != http.StatusForbidden {
		t.Fatalf("publisher without reader: %d", got.Code)
	}
}

func TestOCIReferrersPagination(t *testing.T) {
	f := newOCIHTTPFixture(t)
	image := f.name(f.repository, "app")
	subject := ociDigest([]byte("subject"))
	const artifactType = "application/vnd.example.signature"
	expected := make(map[string]bool)
	for n := range 101 {
		doc := fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[],"subject":{"mediaType":%q,"digest":%q,"size":7},"artifactType":%q,"annotations":{"counter":%q}}`,
			oci.MediaTypeOCIManifest, subject, artifactType, fmt.Sprint(n))
		digest := ociDigest(doc)
		got := f.do(http.MethodPut, image+"/manifests/"+digest, f.write, oci.MediaTypeOCIIndex, doc)
		if got.Code != http.StatusCreated {
			t.Fatalf("publish referrer %d: %d %s", n, got.Code, got.Body)
		}
		expected[digest] = true
	}
	page := image + "/referrers/" + subject + "?artifactType=" + url.QueryEscape(artifactType)
	for _, count := range []int{100, 1} {
		got := f.do(http.MethodGet, page, f.read, "", nil)
		var index struct {
			Manifests []oci.Referrer `json:"manifests"`
		}
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &index) != nil || len(index.Manifests) != count {
			t.Fatalf("page: status=%d descriptors=%d; want %d", got.Code, len(index.Manifests), count)
		}
		for _, ref := range index.Manifests {
			if !expected[ref.Digest] || ref.ArtifactType != artifactType {
				t.Fatalf("unexpected or repeated descriptor: %+v", ref)
			}
			delete(expected, ref.Digest)
		}
		link := got.Header().Get("Link")
		if count == 1 {
			if link != "" {
				t.Fatalf("unexpected next page: %s", link)
			}
			break
		}
		next, ok := strings.CutPrefix(link, "<")
		next, valid := strings.CutSuffix(next, `>; rel="next"`)
		if !ok || !valid || !strings.HasPrefix(next, image+"/referrers/") || !strings.Contains(next, "artifactType="+url.QueryEscape(artifactType)) {
			t.Fatalf("invalid pagination link: %s", link)
		}
		page = next
	}
	if len(expected) != 0 {
		t.Fatalf("missing descriptors: %d", len(expected))
	}
}

func TestOCIReferrersRejectChangingPersistedMediaType(t *testing.T) {
	f := newOCIHTTPFixture(t)
	subject := ociDigest([]byte("subject"))
	doc := fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[],"subject":{"mediaType":%q,"digest":%q,"size":7}}`, oci.MediaTypeOCIManifest, subject)
	digest := ociDigest(doc)
	for _, tc := range []struct {
		repo     string
		original string
		retry    string
		header   string
	}{
		{"docker-first", oci.MediaTypeDockerList, oci.MediaTypeOCIIndex, ""},
		{"oci-first", oci.MediaTypeOCIIndex, oci.MediaTypeDockerList, subject},
	} {
		repo := f.createRepository(t, tc.repo)
		write, read := f.tokens(t, f.owner, repo)
		path := f.name(repo, "app") + "/manifests/" + digest
		for range 2 {
			got := f.do(http.MethodPut, path, write, tc.original, doc)
			if got.Code != http.StatusCreated || got.Header().Get("OCI-Subject") != tc.header {
				t.Fatalf("publish as %s: %d %v %s", tc.original, got.Code, got.Header(), got.Body)
			}
		}
		got := f.do(http.MethodPut, path, write, tc.retry, doc)
		if got.Code != http.StatusBadRequest || got.Header().Get("OCI-Subject") != "" {
			t.Errorf("change %s to %s: %d %v %s", tc.original, tc.retry, got.Code, got.Header(), got.Body)
		}
		got = f.do(http.MethodGet, path, read, "", nil)
		if got.Code != http.StatusOK || got.Header().Get("Content-Type") != tc.original || got.Body.String() != string(doc) {
			t.Fatalf("persisted manifest: %d %v %s", got.Code, got.Header(), got.Body)
		}
	}
}
