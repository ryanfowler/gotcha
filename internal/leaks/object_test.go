package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestObjectStores tests the objects of S3 and MinIO.
func TestObjectStores(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/aws/aws-sdk-go-v2/service/s3/s3.go": `package s3

import (
	"context"
	"io"
)

type Client struct{}
type GetObjectInput struct{ Key *string }
type GetObjectOutput struct {
	Body          io.ReadCloser
	ContentLength *int64
}

func (c *Client) GetObject(ctx context.Context, in *GetObjectInput) (*GetObjectOutput, error) { return nil, nil }
`,
		"github.com/minio/minio-go/v7/minio.go": `package minio

import "context"

type Client struct{}
type Object struct{}
type ObjectInfo struct{ Size int64 }

func (c *Client) GetObject(ctx context.Context, bucket, name string) (*Object, error) { return nil, nil }

func (o *Object) Stat() (ObjectInfo, error)  { return ObjectInfo{}, nil }
func (o *Object) Read(p []byte) (int, error) { return 0, nil }
func (o *Object) Close() error               { return nil }
`,
		"p/p.go": `package p

import (
	"context"
	"encoding/json"
	"io"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/minio/minio-go/v7"
)

type getter interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error)
}

// --- Positives ---

func Read(ctx context.Context, c *s3.Client) ([]byte, error) {
	out, err := c.GetObject(ctx, &s3.GetObjectInput{}) // want "HTTP response body"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(out.Body)
}

func Decode(ctx context.Context, g getter, v any) error {
	out, err := g.GetObject(ctx, &s3.GetObjectInput{}) // want "HTTP response body"
	if err != nil {
		return err
	}
	return json.NewDecoder(out.Body).Decode(v)
}

func ReadMinio(ctx context.Context, c *minio.Client) ([]byte, error) {
	obj, err := c.GetObject(ctx, "b", "x") // want "the MinIO object from GetObject is not closed"
	if err != nil {
		return nil, err
	}
	return io.ReadAll(obj)
}

// --- Negatives ---

func ReadClose(ctx context.Context, g getter) ([]byte, error) {
	out, err := g.GetObject(ctx, &s3.GetObjectInput{})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(out.Body)
}

func Reader(ctx context.Context, g getter) (io.ReadCloser, error) {
	out, err := g.GetObject(ctx, &s3.GetObjectInput{})
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

// StatFirst does not close the object if Stat fails. The goroutine of the object then
// stops.
func StatFirst(ctx context.Context, c *minio.Client) (int64, io.ReadCloser, error) {
	obj, err := c.GetObject(ctx, "b", "x")
	if err != nil {
		return 0, nil, err
	}
	info, err := obj.Stat()
	if err != nil {
		return 0, nil, err
	}
	return info.Size, obj, nil
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{
		report.RuleResourceLeak: true,
		report.RuleHTTPBodyLeak: true,
	}}), "p")
}
