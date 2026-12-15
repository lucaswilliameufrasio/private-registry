// Package manifest parses the OCI document fields used for referrer indexing.
package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
)

const (
	MediaTypeManifest = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeIndex    = "application/vnd.oci.image.index.v1+json"
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func ValidDigest(digest string) bool {
	return digestPattern.MatchString(digest)
}

// Referrer describes a published manifest in an OCI referrers index.
type Referrer struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int               `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

func SupportsSubject(mediaType string) bool {
	return mediaType == MediaTypeManifest || mediaType == MediaTypeIndex
}

type Descriptor struct {
	MediaType string   `json:"mediaType"`
	Digest    string   `json:"digest"`
	Size      *int64   `json:"size"`
	URLs      []string `json:"urls"`
}

func SubjectDigest(raw json.RawMessage) (string, bool) {
	var subject *Descriptor
	if len(raw) == 0 {
		return "", true
	}
	if err := json.Unmarshal(raw, &subject); err != nil {
		return "", false
	}
	if subject == nil {
		return "", true
	}
	if !ValidDigest(subject.Digest) || subject.MediaType == "" || subject.Size == nil || *subject.Size < 0 {
		return "", false
	}
	return subject.Digest, true
}

// ParseReferrer extracts the association from stored document bytes, including
// those published before the referrers index was introduced.
func ParseReferrer(mediaType, digest string, body []byte) (string, Referrer) {
	if !SupportsSubject(mediaType) {
		return "", Referrer{}
	}
	var document struct {
		Subject      json.RawMessage `json:"subject"`
		ArtifactType json.RawMessage `json:"artifactType"`
		Annotations  json.RawMessage `json:"annotations"`
		Config       struct {
			MediaType string `json:"mediaType"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		// Older publishers could store documents with trailing delimiters.
		return "", Referrer{}
	}
	subject, valid := SubjectDigest(document.Subject)
	if !valid || subject == "" {
		return "", Referrer{}
	}
	ref := Referrer{Digest: digest, MediaType: mediaType, Size: len(body)}
	// Older documents could carry malformed optional metadata.
	_ = json.Unmarshal(document.ArtifactType, &ref.ArtifactType)
	if ref.ArtifactType == "" && mediaType == MediaTypeManifest {
		ref.ArtifactType = document.Config.MediaType
	}
	if err := json.Unmarshal(document.Annotations, &ref.Annotations); err != nil {
		ref.Annotations = nil
	}
	return subject, ref
}

// ArtifactTypeKey bounds index keys even for long legacy artifact types.
func ArtifactTypeKey(artifactType string) string {
	sum := sha256.Sum256([]byte(artifactType))
	return hex.EncodeToString(sum[:])
}
