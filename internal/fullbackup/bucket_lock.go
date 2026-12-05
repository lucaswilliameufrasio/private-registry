package fullbackup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/google/uuid"
)

// Keep this key at the bucket root: contenders may use different prefixes,
// DSNs or credentials. There is deliberately no expiry or automatic takeover.
const bucketLockKey = ".registry-backup.lock"

var ErrBucketLocked = errors.New("backup bucket is locked")

type bucketLock struct {
	bucket    Bucket
	etag      string
	uncertain bool
}

func acquireBucketLock(ctx context.Context, bucket Bucket) (*bucketLock, error) {
	owner, err := uuid.NewRandom()
	if err != nil {
		return nil, fmt.Errorf("backup lock identity could not be created: %w", err)
	}
	body := owner.String()
	out, err := bucket.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket.Name), Key: aws.String(bucketLockKey),
		Body: strings.NewReader(body), ContentLength: aws.Int64(int64(len(body))),
		IfNoneMatch: aws.String("*"),
	}, noMutationRetry)
	if err != nil {
		switch statusCode(err) {
		case 409, 412:
			return nil, fmt.Errorf("%w: inspect %s if a previous backup did not exit cleanly", ErrBucketLocked, bucketLockKey)
		default:
			return nil, fmt.Errorf("could not acquire backup lock %s: %w", bucketLockKey, err)
		}
	}
	if aws.ToString(out.ETag) == "" || aws.ToString(out.ETag) == "*" {
		return nil, fmt.Errorf("backup lock %s was created without a usable ETag", bucketLockKey)
	}
	return &bucketLock{bucket: bucket, etag: *out.ETag}, nil
}

func (l *bucketLock) release(ctx context.Context) error {
	if l.uncertain {
		return fmt.Errorf("backup mutation outcome is unknown; lock %s was retained for manual recovery", bucketLockKey)
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_, err := l.bucket.Client.DeleteObject(cleanupCtx, &s3.DeleteObjectInput{
		Bucket: aws.String(l.bucket.Name), Key: aws.String(bucketLockKey), IfMatch: aws.String(l.etag),
	}, noMutationRetry)
	if err != nil {
		return fmt.Errorf("could not release backup lock %s: %w", bucketLockKey, err)
	}
	return nil
}

func (l *bucketLock) recordMutation(err error) {
	if err == nil || l == nil {
		return
	}
	status := statusCode(err)
	// A canceled or failed request may still commit. Keep the lock in that
	// case instead of allowing a second writer to race a late mutation.
	if status < 400 || status >= 500 || status == 408 {
		l.uncertain = true
	}
}

func statusCode(err error) int {
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		return response.HTTPStatusCode()
	}
	return 0
}

func noMutationRetry(options *s3.Options) {
	options.Retryer = aws.NopRetryer{}
}
