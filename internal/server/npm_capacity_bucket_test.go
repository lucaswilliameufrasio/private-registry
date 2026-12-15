//go:build linux

package server

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"private-registry/internal/fullbackup"
)

// capacityBackupBucket supports the operations used by one full backup into
// an empty bucket. It never dials a socket and is used by one backup worker.
type capacityBackupBucket map[string][]byte

func newCapacityBackupBucket() fullbackup.Bucket {
	client := s3.New(s3.Options{
		Region: "fixture", BaseEndpoint: aws.String("https://backup.example.invalid"),
		UsePathStyle: true, Credentials: aws.AnonymousCredentials{},
		HTTPClient: make(capacityBackupBucket), Retryer: aws.NopRetryer{},
	})
	return fullbackup.Bucket{Client: client, Name: "capacity", Prefix: "fixture"}
}

func (bucket capacityBackupBucket) Do(request *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	bucket.serve(response, request)
	return response.Result(), nil
}

func (bucket capacityBackupBucket) serve(response http.ResponseWriter, request *http.Request) {
	if request.URL.Host != "backup.example.invalid" {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Method == http.MethodGet && request.URL.Path == "/capacity" && request.URL.Query().Get("list-type") == "2" {
		bucket.list(response, request.URL.Query().Get("prefix"))
		return
	}
	key, ok := strings.CutPrefix(request.URL.Path, "/capacity/")
	if !ok || key == "" {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	const etag = `"fixture"`
	body, exists := bucket[key]
	switch request.Method {
	case http.MethodPut:
		defer request.Body.Close()
		if exists && request.Header.Get("If-None-Match") == "*" {
			response.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		const maxFixtureObject = 16 << 20
		data, err := io.ReadAll(io.LimitReader(request.Body, maxFixtureObject+1))
		if err != nil || len(data) > maxFixtureObject {
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		bucket[key] = data
		response.Header().Set("ETag", etag)
	case http.MethodGet:
		if !exists {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = response.Write(body)
	case http.MethodDelete:
		if match := request.Header.Get("If-Match"); match != "" && (!exists || match != etag) {
			response.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		delete(bucket, key)
		response.WriteHeader(http.StatusNoContent)
	default:
		response.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (bucket capacityBackupBucket) list(response http.ResponseWriter, prefix string) {
	type object struct {
		Key  string
		Size int
	}
	list := struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		IsTruncated bool
		Contents    []object
	}{}
	for key, data := range bucket {
		if strings.HasPrefix(key, prefix) {
			list.Contents = append(list.Contents, object{Key: key, Size: len(data)})
		}
	}
	slices.SortFunc(list.Contents, func(a, b object) int { return strings.Compare(a.Key, b.Key) })
	response.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(response).Encode(list)
}
