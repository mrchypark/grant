//go:build s3

package grant

import (
	"context"
	"net/url"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func (s *Store) backupS3() (*minio.Client, error) {
	r := s.cfg.Database.Rhiza
	endpoint := r.ObjStoreEndpoint
	if endpoint == "" {
		endpoint = "s3.amazonaws.com"
	}
	secure := !r.ObjStoreInsecure
	if u, e := url.Parse(endpoint); e == nil && u.Host != "" {
		endpoint = u.Host
		secure = u.Scheme == "https"
	}
	return minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(r.ObjStoreAccessKey, r.ObjStoreSecretKey, r.ObjStoreSessionToken), Secure: secure, Region: r.ObjStoreRegion})
}

func (s *Store) uploadBackupS3(ctx context.Context, name, path string) error {
	r := s.cfg.Database.Rhiza
	client, e := s.backupS3()
	if e != nil {
		return e
	}
	_, e = client.FPutObject(ctx, r.ObjStoreBucket, strings.Trim(r.ObjStorePrefix, "/")+"/grant-backups/"+name, path, minio.PutObjectOptions{ContentType: "application/json"})
	return e
}

func (s *Store) ListBackupsS3(ctx context.Context) ([]BackupInfo, error) {
	r := s.cfg.Database.Rhiza
	if r.ObjStoreProvider != "s3" {
		return []BackupInfo{}, nil
	}
	client, e := s.backupS3()
	if e != nil {
		return nil, e
	}
	out := []BackupInfo{}
	for v := range client.ListObjects(ctx, r.ObjStoreBucket, minio.ListObjectsOptions{Prefix: strings.Trim(r.ObjStorePrefix, "/") + "/grant-backups/", Recursive: true}) {
		if v.Err != nil {
			return nil, v.Err
		}
		n := uint64(v.Size)
		out = append(out, BackupInfo{Name: v.Key, LastModified: v.LastModified.Unix(), Size: &n, Storage: "s3"})
	}
	return out, nil
}
