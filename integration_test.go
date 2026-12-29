package kumafs_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"kumafs/internal/adminapi"
	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/s3api"
	"kumafs/internal/sftpapi"
	"kumafs/internal/store"
	"kumafs/internal/uploader"
	"kumafs/internal/vfs"
	"kumafs/internal/webdavapi"
)

type testEnv struct {
	cfg      *config.Config
	st       *store.Store
	quota    *store.DiskQuota
	router   *vfs.Router
	s3Srv    *s3api.Server
	s3HTTP   *httptest.Server
	davHTTP  *httptest.Server
	admHTTP  *httptest.Server
	sftpSrv  *sftpapi.Server
	rwAK     string
	rwSK     string
	roAK     string
	roSK     string
	pubKey   string
	sshPriv  ssh.Signer
	baseDir  string
	rwBucket string
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TempDir = filepath.Join(dir, "tmp")
	cfg.S3Region = "us-east-1"
	cfg.S3BaseDomains = []string{"s3.kumafs.test"}
	cfg.TempSoftLimitBytes = 64 * config.MiB
	cfg.TempHardLimitBytes = 128 * config.MiB
	_ = cfg.Normalize()

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("secretpass"), bcrypt.MinCost)
	if err := st.UpsertAdminUser(context.Background(), "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	adm, err := st.GetAdminUser(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	storageRoot := filepath.Join(dir, "storage")
	_ = os.MkdirAll(storageRoot, 0o755)
	ch := &store.Channel{
		ID:       "ch-local",
		OwnerID:  adm.ID,
		Name:     "local-test",
		Provider: "local",
		RootPath: storageRoot,
		Config:   map[string]string{},
		Enabled:  true,
		Status:   "healthy",
	}
	if err := st.CreateChannel(context.Background(), ch); err != nil {
		t.Fatal(err)
	}

	m := &store.Mount{
		ID:         "mnt-media",
		OwnerID:    adm.ID,
		Bucket:     "media",
		ChannelID:  ch.ID,
		SubPath:    "sub",
		ReadOnly:   false,
		AutoCreate: true,
		Enabled:    true,
	}
	if err := st.CreateMount(context.Background(), m); err != nil {
		t.Fatal(err)
	}

	// Generate SSH keypair for SFTP public key auth test
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sshSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubKeyLine := string(ssh.MarshalAuthorizedKey(sshPub))

	rwCred := &store.Credential{
		ID:            "cred-rw",
		OwnerID:       adm.ID,
		Name:          "rw-user",
		AccessKey:     "KUMARWKEY1234567",
		SecretKey:     "rw-super-secret-key-0123456789abcdef",
		Protocols:     []string{"s3", "webdav", "sftp"},
		Permissions:   []store.BucketRule{{Bucket: "*", Access: "readwrite"}},
		SSHPublicKeys: pubKeyLine,
		Enabled:       true,
	}
	if err := st.CreateCredential(context.Background(), rwCred); err != nil {
		t.Fatal(err)
	}

	roCred := &store.Credential{
		ID:          "cred-ro",
		OwnerID:     adm.ID,
		Name:        "ro-user",
		AccessKey:   "KUMAROKEY1234567",
		SecretKey:   "ro-super-secret-key-0123456789abcdef",
		Protocols:   []string{"s3", "webdav"},
		Permissions: []store.BucketRule{{Bucket: "media", Access: "read"}},
		Enabled:     true,
	}
	if err := st.CreateCredential(context.Background(), roCred); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	metrics := vfs.NewMetrics(st)
	t.Cleanup(metrics.Close)

	rbac := vfs.NewRBAC(st)
	router := vfs.NewRouter(st, bm, rbac, metrics)

	upMgr, err := uploader.NewManager(cfg, store.NewSQLMultipartStore(st), quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upMgr.Close)

	s3Srv := s3api.NewServer(cfg, st, router, upMgr, logger)
	admSrv, err := adminapi.NewServer("test", cfg, st, router, s3Srv, quota, upMgr.StoreBackendName(), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admSrv.Close)
	davSrv := webdavapi.NewServer(router, quota, cfg.TempDir, cfg.TrustedProxies, logger)

	s3HTTP := httptest.NewServer(s3Srv)
	davHTTP := httptest.NewServer(davSrv)
	admHTTP := httptest.NewServer(admSrv)
	t.Cleanup(func() {
		s3HTTP.Close()
		davHTTP.Close()
		admHTTP.Close()
	})

	sftpSrv, err := sftpapi.NewServer("127.0.0.1:0", cfg.SSHHostKeyPath(), cfg.TempDir, router, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	sftpCtx, sftpCancel := context.WithCancel(context.Background())
	go func() { _ = sftpSrv.ListenAndServe(sftpCtx) }()
	t.Cleanup(func() {
		sftpCancel()
		_ = sftpSrv.Close()
	})
	// Wait briefly for listener to bind
	for i := 0; i < 50 && sftpSrv.Addr() == "127.0.0.1:0"; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	return &testEnv{
		cfg:      cfg,
		st:       st,
		quota:    quota,
		router:   router,
		s3Srv:    s3Srv,
		s3HTTP:   s3HTTP,
		davHTTP:  davHTTP,
		admHTTP:  admHTTP,
		sftpSrv:  sftpSrv,
		rwAK:     rwCred.AccessKey,
		rwSK:     rwCred.SecretKey,
		roAK:     roCred.AccessKey,
		roSK:     roCred.SecretKey,
		pubKey:   pubKeyLine,
		sshPriv:  sshSigner,
		baseDir:  dir,
		rwBucket: "media",
	}
}

func newS3Client(endpoint, ak, sk string, usePathStyle bool, targetAddr string) *s3.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if targetAddr != "" && (strings.Contains(addr, "s3.kumafs.test") || strings.Contains(addr, "hot.kumafs.test")) {
				return dialer.DialContext(ctx, network, targetAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	awsCfg := aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider(ak, sk, ""),
		HTTPClient:  &http.Client{Transport: tr},
	}
	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = usePathStyle
	})
}

func TestS3PathStyleAndVirtualHosted(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	targetAddr := env.s3HTTP.Listener.Addr().String()

	// 1. Path-Style client
	psClient := newS3Client(env.s3HTTP.URL, env.rwAK, env.rwSK, true, "")
	buckets, err := psClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		t.Fatalf("ListBuckets failed: %v", err)
	}
	if len(buckets.Buckets) != 1 || aws.ToString(buckets.Buckets[0].Name) != "media" {
		t.Fatalf("unexpected buckets: %+v", buckets.Buckets)
	}

	payload := bytes.Repeat([]byte("KumaFS-VFS-Test-"), 4096) // 64 KiB
	if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hello/path.txt"),
		Body:   bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("Path-Style PutObject failed: %v", err)
	}

	// Range 206 read
	rangeResp, err := psClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hello/path.txt"),
		Range:  aws.String("bytes=0-15"),
	})
	if err != nil {
		t.Fatalf("Range GetObject failed: %v", err)
	}
	part, _ := io.ReadAll(rangeResp.Body)
	_ = rangeResp.Body.Close()
	if string(part) != "KumaFS-VFS-Test-" {
		t.Fatalf("unexpected range content: %q", string(part))
	}

	// 2. Virtual-Hosted Style client (UsePathStyle: false -> media.s3.kumafs.test)
	vhClient := newS3Client("http://s3.kumafs.test", env.rwAK, env.rwSK, false, targetAddr)
	vhResp, err := vhClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hello/path.txt"),
	})
	if err != nil {
		t.Fatalf("Virtual-Hosted GetObject failed: %v", err)
	}
	got, _ := io.ReadAll(vhResp.Body)
	_ = vhResp.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("Virtual-Hosted body mismatch: got %d bytes want %d", len(got), len(payload))
	}

	// Virtual-Hosted PutObject
	vhData := []byte("uploaded via virtual host!")
	if _, err := vhClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("vhost/test.txt"),
		Body:   bytes.NewReader(vhData),
	}); err != nil {
		t.Fatalf("Virtual-Hosted PutObject failed: %v", err)
	}

	// ListObjectsV2 with delimiter "/"
	listResp, err := vhClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String("media"),
		Delimiter: aws.String("/"),
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 failed: %v", err)
	}
	if len(listResp.CommonPrefixes) < 2 {
		t.Fatalf("expected >= 2 common prefixes, got %+v", listResp.CommonPrefixes)
	}

	// ListObjectsV2 with encoding-type=url
	encList, err := vhClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:       aws.String("media"),
		EncodingType: types.EncodingTypeUrl,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 encoding-type=url failed: %v", err)
	}
	if encList.EncodingType != types.EncodingTypeUrl {
		t.Fatalf("expected EncodingType=url, got %q", encList.EncodingType)
	}

	// Conditional GET If-None-Match -> 304 Not Modified
	headResp, err := vhClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("vhost/test.txt"),
	})
	if err != nil || headResp.ETag == nil {
		t.Fatalf("HeadObject failed: %v", err)
	}
	if _, err := vhClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket:      aws.String("media"),
		Key:         aws.String("vhost/test.txt"),
		IfNoneMatch: headResp.ETag,
	}); err == nil || !strings.Contains(err.Error(), "304") && !strings.Contains(err.Error(), "NotModified") {
		t.Fatalf("expected 304 Not Modified for matching If-None-Match, got %v", err)
	}

	// Presigned GET via Virtual-Hosted Style
	presigner := s3.NewPresignClient(vhClient)
	pre, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("vhost/test.txt"),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignGetObject failed: %v", err)
	}
	if !strings.Contains(pre.URL, "media.s3.kumafs.test") {
		t.Fatalf("expected virtual host in presigned URL, got %s", pre.URL)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	preClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, targetAddr)
		},
	}}
	preResp, err := preClient.Get(pre.URL)
	if err != nil {
		t.Fatalf("Presigned GET failed: %v", err)
	}
	preBody, _ := io.ReadAll(preResp.Body)
	_ = preResp.Body.Close()
	if preResp.StatusCode != 200 || !bytes.Equal(preBody, vhData) {
		t.Fatalf("Presigned GET unexpected: status=%d body=%q", preResp.StatusCode, string(preBody))
	}

	// PutBucketCors + OPTIONS preflight
	if _, err := vhClient.PutBucketCors(ctx, &s3.PutBucketCorsInput{
		Bucket: aws.String("media"),
		CORSConfiguration: &types.CORSConfiguration{
			CORSRules: []types.CORSRule{{
				AllowedOrigins: []string{"https://cloudreve.example.com"},
				AllowedMethods: []string{"PUT", "GET"},
				AllowedHeaders: []string{"*"},
				ExposeHeaders:  []string{"ETag"},
			}},
		},
	}); err != nil {
		t.Fatalf("PutBucketCors failed: %v", err)
	}
	optReq, _ := http.NewRequest(http.MethodOptions, "http://media.s3.kumafs.test/vhost/test.txt", nil)
	optReq.Header.Set("Origin", "https://cloudreve.example.com")
	optReq.Header.Set("Access-Control-Request-Method", "PUT")
	optResp, err := preClient.Do(optReq)
	if err != nil {
		t.Fatalf("OPTIONS preflight failed: %v", err)
	}
	_ = optResp.Body.Close()
	if optResp.Header.Get("Access-Control-Allow-Origin") != "https://cloudreve.example.com" ||
		!strings.Contains(optResp.Header.Get("Access-Control-Expose-Headers"), "ETag") {
		t.Fatalf("CORS headers mismatch: %+v", optResp.Header)
	}

	// Multipart Upload (out-of-order: Part 2 then Part 1)
	createMP, err := vhClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("media"),
		Key:    aws.String("mp/big.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}
	part1 := bytes.Repeat([]byte("A"), 256*1024)
	part2 := bytes.Repeat([]byte("B"), 128*1024)

	up2, err := vhClient.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String("media"),
		Key:        aws.String("mp/big.bin"),
		UploadId:   createMP.UploadId,
		PartNumber: aws.Int32(2),
		Body:       bytes.NewReader(part2),
	})
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}
	up1, err := vhClient.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String("media"),
		Key:        aws.String("mp/big.bin"),
		UploadId:   createMP.UploadId,
		PartNumber: aws.Int32(1),
		Body:       bytes.NewReader(part1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}
	if _, err := vhClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String("media"),
		Key:      aws.String("mp/big.bin"),
		UploadId: createMP.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag},
				{PartNumber: aws.Int32(2), ETag: up2.ETag},
			},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}
	if env.quota.Used() != 0 {
		t.Fatalf("expected temp spool quota released to 0, got %d", env.quota.Used())
	}
	mpGet, err := vhClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("mp/big.bin"),
	})
	if err != nil {
		t.Fatalf("GetObject multipart failed: %v", err)
	}
	mpBytes, _ := io.ReadAll(mpGet.Body)
	_ = mpGet.Body.Close()
	if !bytes.Equal(mpBytes, append(part1, part2...)) {
		t.Fatalf("multipart payload mismatch: got %d bytes", len(mpBytes))
	}

	// CopyObject & DeleteObjects
	if _, err := vhClient.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     aws.String("media"),
		Key:        aws.String("vhost/copy.txt"),
		CopySource: aws.String("/media/vhost/test.txt"),
	}); err != nil {
		t.Fatalf("CopyObject failed: %v", err)
	}
	if _, err := vhClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("media"),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{Key: aws.String("vhost/copy.txt")},
				{Key: aws.String("vhost/test.txt")},
			},
		},
	}); err != nil {
		t.Fatalf("DeleteObjects failed: %v", err)
	}

	// Read-only RBAC enforcement
	roClient := newS3Client(env.s3HTTP.URL, env.roAK, env.roSK, true, "")
	if _, err := roClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hello/path.txt"),
	}); err != nil {
		t.Fatalf("RO GetObject should succeed: %v", err)
	}
	if _, err := roClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("forbidden.txt"),
		Body:   strings.NewReader("nope"),
	}); err == nil {
		t.Fatalf("RO PutObject should fail with AccessDenied")
	}
}

func TestWebDAVGateway(t *testing.T) {
	env := setupTestEnv(t)
	client := &http.Client{}

	do := func(method, p, body, user, pass string) *http.Response {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, env.davHTTP.URL+p, r)
		req.SetBasicAuth(user, pass)
		if method == "PROPFIND" {
			req.Header.Set("Depth", "1")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("WebDAV %s %s failed: %v", method, p, err)
		}
		return resp
	}

	// Root PROPFIND lists bucket "media"
	resp := do("PROPFIND", "/", "", env.rwAK, env.rwSK)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMultiStatus || !strings.Contains(string(b), "media") {
		t.Fatalf("WebDAV root PROPFIND unexpected: status=%d body=%s", resp.StatusCode, string(b))
	}

	// MKCOL, PUT, GET, MOVE, DELETE
	r1 := do("MKCOL", "/media/davdir", "", env.rwAK, env.rwSK)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL status = %d", r1.StatusCode)
	}

	r2 := do("PUT", "/media/davdir/note.txt", "hello webdav", env.rwAK, env.rwSK)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated && r2.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status = %d", r2.StatusCode)
	}

	r3 := do("GET", "/media/davdir/note.txt", "", env.roAK, env.roSK)
	got, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusOK || string(got) != "hello webdav" {
		t.Fatalf("RO GET unexpected: status=%d body=%q", r3.StatusCode, string(got))
	}

	// RO PUT forbidden
	rDeny := do("PUT", "/media/davdir/blocked.txt", "x", env.roAK, env.roSK)
	_ = rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for RO WebDAV PUT, got %d", rDeny.StatusCode)
	}

	// MOVE & DELETE
	mvReq, _ := http.NewRequest("MOVE", env.davHTTP.URL+"/media/davdir/note.txt", nil)
	mvReq.SetBasicAuth(env.rwAK, env.rwSK)
	mvReq.Header.Set("Destination", env.davHTTP.URL+"/media/davdir/moved.txt")
	mvResp, err := client.Do(mvReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mvResp.Body.Close()
	if mvResp.StatusCode != http.StatusCreated && mvResp.StatusCode != http.StatusNoContent {
		t.Fatalf("MOVE status = %d", mvResp.StatusCode)
	}

	rDel := do("DELETE", "/media/davdir/moved.txt", "", env.rwAK, env.rwSK)
	_ = rDel.Body.Close()
	if rDel.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d", rDel.StatusCode)
	}
}

func TestSFTPGatewayPasswordAndPubKey(t *testing.T) {
	env := setupTestEnv(t)

	for _, tc := range []struct {
		name string
		auth ssh.AuthMethod
	}{
		{"password", ssh.Password(env.rwSK)},
		{"pubkey", ssh.PublicKeys(env.sshPriv)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sshCfg := &ssh.ClientConfig{
				User:            env.rwAK,
				Auth:            []ssh.AuthMethod{tc.auth},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			}
			conn, err := ssh.Dial("tcp", env.sftpSrv.Addr(), sshCfg)
			if err != nil {
				t.Fatalf("ssh dial failed: %v", err)
			}
			defer conn.Close()

			sc, err := sftp.NewClient(conn)
			if err != nil {
				t.Fatalf("sftp client failed: %v", err)
			}
			defer sc.Close()

			rootEntries, err := sc.ReadDir("/")
			if err != nil {
				t.Fatalf("ReadDir / failed: %v", err)
			}
			if len(rootEntries) != 1 || rootEntries[0].Name() != "media" {
				t.Fatalf("unexpected root entries: %+v", rootEntries)
			}

			dir := "/media/sftp-" + tc.name
			if err := sc.Mkdir(dir); err != nil {
				t.Fatalf("Mkdir failed: %v", err)
			}
			f, err := sc.Create(dir + "/hello.bin")
			if err != nil {
				t.Fatalf("Create failed: %v", err)
			}
			data := []byte("0123456789ABCDEF-SFTP")
			if _, err := f.Write(data); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}

			rf, err := sc.Open(dir + "/hello.bin")
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			buf := make([]byte, 4)
			n, err := rf.ReadAt(buf, 10)
			_ = rf.Close()
			if err != nil && err != io.EOF {
				t.Fatalf("ReadAt failed: %v", err)
			}
			if string(buf[:n]) != "ABCD" {
				t.Fatalf("ReadAt mismatch: got %q want ABCD", string(buf[:n]))
			}

			if err := sc.Rename(dir+"/hello.bin", dir+"/renamed.bin"); err != nil {
				t.Fatalf("Rename failed: %v", err)
			}
			if err := sc.Remove(dir + "/renamed.bin"); err != nil {
				t.Fatalf("Remove failed: %v", err)
			}
		})
	}
}

func TestAdminAPIAndDynamicVirtualHostHotReload(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// 1. Login
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secretpass"})
	resp, err := http.Post(env.admHTTP.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || loginRes.Token == "" {
		t.Fatalf("admin login failed: status=%d", resp.StatusCode)
	}

	req := func(method, p string, body any) *http.Response {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		hreq, _ := http.NewRequest(method, env.admHTTP.URL+p, r)
		hreq.Header.Set("Authorization", "Bearer "+loginRes.Token)
		hreq.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// 2. Hot-reload S3 Virtual-Hosted Base Domains to include hot.kumafs.test
	setRes := req(http.MethodPut, "/api/v1/settings", map[string]any{
		"s3_region":            "us-east-1",
		"s3_base_domains":      []string{"hot.kumafs.test", "s3.kumafs.test"},
		"cors_allowed_origins": []string{"*"},
	})
	_ = setRes.Body.Close()
	if setRes.StatusCode != 200 {
		t.Fatalf("PUT settings failed: %d", setRes.StatusCode)
	}

	// 3. Verify S3 immediately accepts Virtual-Hosted requests on media.hot.kumafs.test
	hotClient := newS3Client("http://hot.kumafs.test", env.rwAK, env.rwSK, false, env.s3HTTP.Listener.Addr().String())
	if _, err := hotClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hot.txt"),
		Body:   strings.NewReader(fmt.Sprintf("hot-reload-ok-%d", time.Now().Unix())),
	}); err != nil {
		t.Fatalf("Hot-reloaded Virtual-Hosted PutObject failed: %v", err)
	}

	// 4. Verify Overview & Providers respond 200
	ovRes := req(http.MethodGet, "/api/v1/overview", nil)
	var ovMap map[string]any
	_ = json.NewDecoder(ovRes.Body).Decode(&ovMap)
	_ = ovRes.Body.Close()
	if ovRes.StatusCode != 200 || ovMap["db_driver"] != "sqlite" || ovMap["multipart_store"] != "sqlite" {
		t.Fatalf("GET overview unexpected: status=%d body=%+v", ovRes.StatusCode, ovMap)
	}
	prRes := req(http.MethodGet, "/api/v1/providers", nil)
	var provs []map[string]any
	_ = json.NewDecoder(prRes.Body).Decode(&provs)
	_ = prRes.Body.Close()
	if prRes.StatusCode != 200 || len(provs) < 10 {
		t.Fatalf("expected >= 10 providers, got status=%d count=%d", prRes.StatusCode, len(provs))
	}

	// 5. Verify creating a credential records an ADMIN audit log entry
	credRes := req(http.MethodPost, "/api/v1/credentials", map[string]any{
		"name":      "audit-test-key",
		"protocols": []string{"s3"},
	})
	_ = credRes.Body.Close()
	if credRes.StatusCode != http.StatusCreated {
		t.Fatalf("POST credentials failed: %d", credRes.StatusCode)
	}

	// 6. Verify admin username rename via PUT /api/v1/auth/profile
	profRes := req(http.MethodPut, "/api/v1/auth/profile", map[string]string{
		"current_password": "secretpass",
		"new_username":     "kumaadmin",
		"new_password":     "",
	})
	var profData struct {
		Username string `json:"username"`
		Token    string `json:"token"`
	}
	_ = json.NewDecoder(profRes.Body).Decode(&profData)
	_ = profRes.Body.Close()
	if profRes.StatusCode != 200 || profData.Username != "kumaadmin" || profData.Token == "" {
		t.Fatalf("PUT profile rename failed: status=%d data=%+v", profRes.StatusCode, profData)
	}
	loginRes.Token = profData.Token

	// Wait briefly for async audit writer to flush
	time.Sleep(150 * time.Millisecond)
	auditRes := req(http.MethodGet, "/api/v1/audit?protocol=admin&page=1&page_size=50", nil)
	var auditPage struct {
		Items    []store.AuditLog `json:"items"`
		Total    int64            `json:"total"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
	}
	_ = json.NewDecoder(auditRes.Body).Decode(&auditPage)
	_ = auditRes.Body.Close()
	if auditRes.StatusCode != 200 || auditPage.Page != 1 || auditPage.PageSize != 50 || auditPage.Total < 4 {
		t.Fatalf("GET admin audit failed: status=%d page=%d size=%d total=%d", auditRes.StatusCode, auditPage.Page, auditPage.PageSize, auditPage.Total)
	}
	seenActions := map[string]bool{}
	for _, l := range auditPage.Items {
		seenActions[l.Action] = true
	}
	for _, mustAction := range []string{"AdminLogin", "UpdateSettings", "CreateCredential", "AdminUpdateProfile"} {
		if !seenActions[mustAction] {
			t.Fatalf("expected admin audit action %q in %+v", mustAction, seenActions)
		}
	}

	// Verify pagination returns disjoint slices with identical total
	p1Res := req(http.MethodGet, "/api/v1/audit?protocol=admin&page=1&page_size=2", nil)
	var p1 struct {
		Items []store.AuditLog `json:"items"`
		Total int64            `json:"total"`
	}
	_ = json.NewDecoder(p1Res.Body).Decode(&p1)
	_ = p1Res.Body.Close()
	p2Res := req(http.MethodGet, "/api/v1/audit?protocol=admin&page=2&page_size=2", nil)
	var p2 struct {
		Items []store.AuditLog `json:"items"`
		Total int64            `json:"total"`
	}
	_ = json.NewDecoder(p2Res.Body).Decode(&p2)
	_ = p2Res.Body.Close()
	if p1Res.StatusCode != 200 || p2Res.StatusCode != 200 || len(p1.Items) != 2 || len(p2.Items) != 2 || p1.Total != p2.Total {
		t.Fatalf("audit pagination failed: p1=%d/%d p2=%d/%d", len(p1.Items), p1.Total, len(p2.Items), p2.Total)
	}
	seenIDs := map[int64]bool{}
	for _, it := range append(p1.Items, p2.Items...) {
		if seenIDs[it.ID] {
			t.Fatalf("duplicate audit id %d across pages", it.ID)
		}
		seenIDs[it.ID] = true
	}
}

func TestMultiAccountIsolationAndAdminPanel(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	doJSON := func(method, p, token string, body any) (*http.Response, []byte) {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		hreq, _ := http.NewRequest(method, env.admHTTP.URL+p, r)
		if token != "" {
			hreq.Header.Set("Authorization", "Bearer "+token)
		}
		hreq.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res, raw
	}

	login := func(username, password string) (string, int) {
		res, raw := doJSON(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
			"username": username,
			"password": password,
		})
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.Token, res.StatusCode
	}

	adminTok, code := login("admin", "secretpass")
	if code != 200 || adminTok == "" {
		t.Fatalf("admin login failed: %d", code)
	}

	// Admin creates alice and bob
	res, raw := doJSON(http.MethodPost, "/api/v1/admin/users", adminTok, map[string]any{
		"username":     "alice",
		"display_name": "Alice User",
		"password":     "alicepass1",
		"role":         "user",
		"enabled":      true,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create alice failed: %d %s", res.StatusCode, string(raw))
	}
	var aliceUser struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &aliceUser)

	res, raw = doJSON(http.MethodPost, "/api/v1/admin/users", adminTok, map[string]any{
		"username":     "bob",
		"display_name": "Bob User",
		"password":     "bobpass123",
		"role":         "user",
		"enabled":      true,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create bob failed: %d %s", res.StatusCode, string(raw))
	}

	aliceTok, code := login("alice", "alicepass1")
	if code != 200 {
		t.Fatalf("alice login failed: %d", code)
	}

	// Alice cannot access admin endpoints or mutate global settings / clear audit
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/admin/users"},
		{http.MethodPut, "/api/v1/settings"},
		{http.MethodDelete, "/api/v1/audit"},
	} {
		r, _ := doJSON(tc.method, tc.path, aliceTok, map[string]any{})
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for alice on %s %s, got %d", tc.method, tc.path, r.StatusCode)
		}
	}

	// Alice cannot see admin's channel/mount or access admin's explorer bucket
	r, raw := doJSON(http.MethodGet, "/api/v1/channels", aliceTok, nil)
	if r.StatusCode != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("alice should see 0 channels, got %d %s", r.StatusCode, string(raw))
	}
	r, _ = doJSON(http.MethodGet, "/api/v1/explorer/media", aliceTok, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("alice should get 403 on admin bucket explorer, got %d", r.StatusCode)
	}

	// Alice (non-admin) is blocked from creating a host local disk channel via API
	aliceDir := filepath.Join(env.baseDir, "alice-storage")
	_ = os.MkdirAll(aliceDir, 0o755)
	r, raw = doJSON(http.MethodPost, "/api/v1/channels", aliceTok, map[string]any{
		"name":      "alice-local",
		"provider":  "local",
		"root_path": aliceDir,
		"enabled":   true,
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin creating local channel, got %d %s", r.StatusCode, string(raw))
	}
	// Seed Alice's isolated local channel directly in store to continue testing tenant mount/S3 isolation
	aliceCh := store.Channel{
		ID:       "ch-alice-local",
		OwnerID:  aliceUser.ID,
		Name:     "alice-local",
		Provider: "local",
		RootPath: aliceDir,
		Config:   map[string]string{},
		Enabled:  true,
		Status:   "healthy",
	}
	if err := env.st.CreateChannel(ctx, &aliceCh); err != nil {
		t.Fatalf("seed alice channel failed: %v", err)
	}
	env.router.Backend().InvalidateChannel(aliceCh.ID)

	r, raw = doJSON(http.MethodPost, "/api/v1/mounts", aliceTok, map[string]any{
		"bucket":     "alice-bkt",
		"channel_id": aliceCh.ID,
		"enabled":    true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("alice create mount failed: %d %s", r.StatusCode, string(raw))
	}

	r, raw = doJSON(http.MethodPost, "/api/v1/credentials", aliceTok, map[string]any{
		"name":        "alice-s3",
		"protocols":   []string{"s3"},
		"permissions": []store.BucketRule{{Bucket: "*", Access: "readwrite"}},
		"enabled":     true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("alice create credential failed: %d %s", r.StatusCode, string(raw))
	}
	var aliceCred store.Credential
	_ = json.Unmarshal(raw, &aliceCred)

	// Alice's S3 credential with bucket "*" sees ONLY alice-bkt and gets denied on admin's "media" bucket
	aliceS3 := newS3Client(env.s3HTTP.URL, aliceCred.AccessKey, aliceCred.SecretKey, true, "")
	bktList, err := aliceS3.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		t.Fatalf("alice ListBuckets failed: %v", err)
	}
	if len(bktList.Buckets) != 1 || aws.ToString(bktList.Buckets[0].Name) != "alice-bkt" {
		t.Fatalf("alice ListBuckets should only contain alice-bkt, got %+v", bktList.Buckets)
	}
	if _, err := aliceS3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("alice-bkt"),
		Key:    aws.String("hello.txt"),
		Body:   strings.NewReader("alice-only"),
	}); err != nil {
		t.Fatalf("alice PutObject on own bucket failed: %v", err)
	}
	if _, err := aliceS3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("hack.txt"),
		Body:   strings.NewReader("nope"),
	}); err == nil {
		t.Fatalf("alice S3 PutObject on admin bucket 'media' must fail")
	}

	// Admin disables alice -> blocks both WebAdmin session (401) and S3 credential (error)
	r, raw = doJSON(http.MethodPut, "/api/v1/admin/users/"+aliceUser.ID, adminTok, map[string]any{
		"username":     "alice",
		"display_name": "Alice User",
		"role":         "user",
		"enabled":      false,
	})
	if r.StatusCode != 200 {
		t.Fatalf("disable alice failed: %d %s", r.StatusCode, string(raw))
	}
	r, _ = doJSON(http.MethodGet, "/api/v1/auth/me", aliceTok, nil)
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled alice session should return 401, got %d", r.StatusCode)
	}
	if _, err := aliceS3.ListBuckets(ctx, &s3.ListBucketsInput{}); err == nil {
		t.Fatalf("disabled alice S3 credential must fail")
	}

	// Re-enable alice works
	r, _ = doJSON(http.MethodPut, "/api/v1/admin/users/"+aliceUser.ID, adminTok, map[string]any{
		"username":     "alice",
		"display_name": "Alice User",
		"role":         "user",
		"enabled":      true,
	})
	if r.StatusCode != 200 {
		t.Fatalf("re-enable alice failed: %d", r.StatusCode)
	}
	if _, err := aliceS3.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		t.Fatalf("re-enabled alice S3 should work: %v", err)
	}

	// Delete without cascade -> 409; with ?cascade=true -> 200
	r, _ = doJSON(http.MethodDelete, "/api/v1/admin/users/"+aliceUser.ID, adminTok, nil)
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 deleting alice without cascade, got %d", r.StatusCode)
	}
	r, raw = doJSON(http.MethodDelete, "/api/v1/admin/users/"+aliceUser.ID+"?cascade=true", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 cascade deleting alice, got %d %s", r.StatusCode, string(raw))
	}
}

func TestFirstRegisteredUserBecomesAdminAndRegistrationGate(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TempDir = filepath.Join(dir, "tmp")
	_ = cfg.Normalize()

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Seed an unowned bootstrapped channel/mount/credential (like main.go bootstrap on fresh DB)
	chDir := filepath.Join(dir, "storage")
	_ = os.MkdirAll(chDir, 0o755)
	if err := st.CreateChannel(context.Background(), &store.Channel{
		ID: "ch-boot", Name: "local-default", Provider: "local", RootPath: chDir, Enabled: true, Status: "healthy",
	}); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	metrics := vfs.NewMetrics(st)
	defer metrics.Close()
	router := vfs.NewRouter(st, bm, vfs.NewRBAC(st), metrics)
	upMgr, err := uploader.NewManager(cfg, store.NewSQLMultipartStore(st), quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer upMgr.Close()
	s3Srv := s3api.NewServer(cfg, st, router, upMgr, logger)
	admSrv, err := adminapi.NewServer("test", cfg, st, router, s3Srv, quota, upMgr.StoreBackendName(), logger)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(admSrv)
	defer srv.Close()

	// 1. Fresh DB: 0 users -> needs_setup=true, registration_open=true even though allow_registration=false
	resp, err := http.Get(srv.URL + "/api/v1/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	var authCfg map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&authCfg)
	_ = resp.Body.Close()
	if authCfg["needs_setup"] != true || authCfg["registration_open"] != true || authCfg["allow_registration"] != false {
		t.Fatalf("unexpected fresh auth config: %+v", authCfg)
	}

	postJSON := func(p, tok string, body any, method string) (*http.Response, []byte) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+p, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res, raw
	}

	// 2. First registered account becomes admin and claims bootstrapped channel
	res, raw := postJSON("/api/v1/auth/register", "", map[string]string{
		"username": "founder", "display_name": "Founder", "password": "strongpassword",
	}, http.MethodPost)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("first register failed: %d %s", res.StatusCode, string(raw))
	}
	var first struct {
		ID    string `json:"id"`
		Role  string `json:"role"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &first)
	if first.Role != "admin" {
		t.Fatalf("first user must be admin, got %q", first.Role)
	}
	bootCh, err := st.GetChannel(context.Background(), "ch-boot")
	if err != nil || bootCh.OwnerID != first.ID {
		t.Fatalf("expected founder %q to claim bootstrapped channel, got owner=%q err=%v", first.ID, bootCh.OwnerID, err)
	}

	// 3. Now 1 user exists: allow_registration defaults to false -> second register is rejected (403)
	res, raw = postJSON("/api/v1/auth/register", "", map[string]string{
		"username": "stranger", "password": "strongpassword",
	}, http.MethodPost)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when registration is closed after first user, got %d %s", res.StatusCode, string(raw))
	}

	// 4. Admin enables allow_registration -> second register succeeds with role="user"
	res, raw = postJSON("/api/v1/settings", first.Token, map[string]any{
		"s3_region":            "us-east-1",
		"s3_base_domains":      []string{"s3.localhost"},
		"cors_allowed_origins": []string{"*"},
		"allow_registration":   true,
	}, http.MethodPut)
	if res.StatusCode != 200 {
		t.Fatalf("enable registration failed: %d %s", res.StatusCode, string(raw))
	}
	res, raw = postJSON("/api/v1/auth/register", "", map[string]string{
		"username": "member1", "password": "strongpassword",
	}, http.MethodPost)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("second register failed after enabling: %d %s", res.StatusCode, string(raw))
	}
	var second struct {
		Role string `json:"role"`
	}
	_ = json.Unmarshal(raw, &second)
	if second.Role != "user" {
		t.Fatalf("second user must have role='user', got %q", second.Role)
	}
}

func TestMIAOMCPassportFullFlowAndRevocation(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	var revoked bool
	var needRotate bool
	rotated := false

	// Mock MIAOMC Passport v1.1.0+ server
	passportMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/oauth/ticket/generate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": true, "code": 200, "message": "ok",
				"data": map[string]string{
					"ticket":      "tkt-mock-1",
					"redirect_to": "https://passport.mock/authorize?ticket=tkt-mock-1",
				},
			})
		case "/api/v1/oauth/ticket/redeem":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": true, "code": 200, "message": "ok",
				"data": map[string]string{"introspect_token": "it-mock-1"},
			})
		case "/api/v1/oauth/introspect/redeem":
			tok := r.Header.Get("x-miaomc-introspect")
			if revoked {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": false, "code": 403, "message": "Subject has not authorized this app",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": true, "code": 200, "message": "ok",
				"data": map[string]any{
					"introspect_data": map[string]any{
						"app_id":       "550e8400-e29b-41d4-a716-446655440000",
						"subject_type": "user",
						"subject_id":   "pairwise-uuid-steve",
						"subject_name": "SteveMC",
						"need_rotate":  needRotate && tok == "it-mock-1",
						"meta_data": map[string]any{
							"pairwised":  true,
							"is_rotate":  tok == "it-mock-2",
							"created_at": time.Now().Unix(),
							"expired_at": time.Now().Add(7 * 24 * time.Hour).Unix(),
						},
					},
					"required_data": map[string]any{
						"username":     "steve_mc",
						"display_name": "SteveMC",
					},
				},
			})
		case "/api/v1/oauth/introspect/rotate":
			rotated = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": true, "code": 200, "message": "rotated",
				"data": map[string]string{"introspect_token": "it-mock-2"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer passportMock.Close()

	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TempDir = filepath.Join(dir, "tmp")
	cfg.PassportEnabled = true
	cfg.PassportBaseURL = passportMock.URL + "/api/v1"
	cfg.PassportAppID = "550e8400-e29b-41d4-a716-446655440000"
	cfg.PassportAppSecret = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	_ = cfg.Normalize()

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	quota := store.NewDiskQuota(cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	metrics := vfs.NewMetrics(st)
	defer metrics.Close()
	router := vfs.NewRouter(st, bm, vfs.NewRBAC(st), metrics)
	upMgr, err := uploader.NewManager(cfg, store.NewSQLMultipartStore(st), quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer upMgr.Close()
	s3Srv := s3api.NewServer(cfg, st, router, upMgr, logger)
	admSrv, err := adminapi.NewServer("test", cfg, st, router, s3Srv, quota, upMgr.StoreBackendName(), logger)
	if err != nil {
		t.Fatal(err)
	}
	admSrv.SetPassportVerifyTTL(0) // verify every request in test
	srv := httptest.NewServer(admSrv)
	defer srv.Close()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Start Passport login on fresh DB
	startRes, err := noRedirect.Get(srv.URL + "/api/v1/auth/passport/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = startRes.Body.Close()
	if startRes.StatusCode != http.StatusFound || !strings.Contains(startRes.Header.Get("Location"), "passport.mock/authorize") {
		t.Fatalf("unexpected passport login redirect: %d %s", startRes.StatusCode, startRes.Header.Get("Location"))
	}

	// 2. Callback creates first user automatically as admin
	cbReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/passport/callback?passport-ticket=tkt-mock-1", nil)
	for _, c := range startRes.Cookies() {
		cbReq.AddCookie(c)
	}
	cbRes, err := noRedirect.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbRes.Body.Close()
	if cbRes.StatusCode != http.StatusFound || cbRes.Header.Get("Location") != "/" {
		t.Fatalf("unexpected passport callback redirect: %d %s", cbRes.StatusCode, cbRes.Header.Get("Location"))
	}
	var sessionCookie *http.Cookie
	for _, c := range cbRes.Cookies() {
		if c.Name == "kumafs_session" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing kumafs_session cookie after passport callback")
	}

	// 3. Call /api/v1/auth/me with need_rotate=true -> triggers silent token rotation
	needRotate = true
	meReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRes, err := http.DefaultClient.Do(meReq)
	if err != nil {
		t.Fatal(err)
	}
	var me map[string]any
	_ = json.NewDecoder(meRes.Body).Decode(&me)
	_ = meRes.Body.Close()
	if meRes.StatusCode != 200 || me["role"] != "admin" || me["username"] != "steve_mc" || me["passport_subject_id"] != "pairwise-uuid-steve" {
		t.Fatalf("unexpected passport /me: %d %+v", meRes.StatusCode, me)
	}
	if !rotated {
		t.Fatal("expected Passport introspect token rotation to be triggered")
	}

	// 4. Revoke at Passport side -> Fail-Closed returns 401
	revoked = true
	revReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/me", nil)
	revReq.AddCookie(sessionCookie)
	revRes, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revRes.Body.Close()
	if revRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after Passport revocation, got %d", revRes.StatusCode)
	}

	// 5. Login CSRF rejection: missing intent cookie or mismatched ticket must redirect with passport_error
	csrfRes, err := noRedirect.Get(srv.URL + "/api/v1/auth/passport/callback?passport-ticket=tkt-mock-1")
	if err != nil {
		t.Fatal(err)
	}
	_ = csrfRes.Body.Close()
	if csrfRes.StatusCode != http.StatusFound || !strings.Contains(csrfRes.Header.Get("Location"), "passport_error=") {
		t.Fatalf("expected passport_error redirect without intent cookie, got %d %s", csrfRes.StatusCode, csrfRes.Header.Get("Location"))
	}
	mismatchReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/passport/callback?passport-ticket=tkt-attacker", nil)
	for _, c := range startRes.Cookies() {
		mismatchReq.AddCookie(c)
	}
	mismatchRes, err := noRedirect.Do(mismatchReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mismatchRes.Body.Close()
	if mismatchRes.StatusCode != http.StatusFound || !strings.Contains(mismatchRes.Header.Get("Location"), "passport_error=") {
		t.Fatalf("expected passport_error redirect for mismatched ticket, got %d %s", mismatchRes.StatusCode, mismatchRes.Header.Get("Location"))
	}

	// 6. Bearer-authenticated profile update must preserve Passport session binding (no bypass on revocation)
	revoked = false
	startRes2, err := noRedirect.Get(srv.URL + "/api/v1/auth/passport/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = startRes2.Body.Close()
	cbReq2, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/passport/callback?passport-ticket=tkt-mock-1", nil)
	for _, c := range startRes2.Cookies() {
		cbReq2.AddCookie(c)
	}
	cbRes2, err := noRedirect.Do(cbReq2)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbRes2.Body.Close()
	var bearerTok string
	for _, c := range cbRes2.Cookies() {
		if c.Name == "kumafs_session" {
			bearerTok = c.Value
		}
	}
	profBody, _ := json.Marshal(map[string]string{"new_username": "steve_mc", "display_name": "Steve New"})
	profReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/auth/profile", bytes.NewReader(profBody))
	profReq.Header.Set("Authorization", "Bearer "+bearerTok)
	profReq.Header.Set("Content-Type", "application/json")
	profRes, err := http.DefaultClient.Do(profReq)
	if err != nil {
		t.Fatal(err)
	}
	var profOut struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(profRes.Body).Decode(&profOut)
	_ = profRes.Body.Close()
	if profRes.StatusCode != 200 || profOut.Token == "" {
		t.Fatalf("passport bearer profile update failed: %d", profRes.StatusCode)
	}
	revoked = true
	checkReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/auth/me", nil)
	checkReq.Header.Set("Authorization", "Bearer "+profOut.Token)
	checkRes, err := http.DefaultClient.Do(checkReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = checkRes.Body.Close()
	if checkRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking passport session updated via Bearer token, got %d", checkRes.StatusCode)
	}
}

func TestSecurityHardeningIntegration(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// 1. Tampered non-chunked PutObject X-Amz-Content-Sha256 -> 400 XAmzContentSHA256Mismatch
	presigner := s3.NewPresignClient(newS3Client(env.s3HTTP.URL, env.rwAK, env.rwSK, true, ""))
	goodBody := []byte("authentic-content")
	badSum := sha256.Sum256([]byte("other-content"))
	badHashHex := hex.EncodeToString(badSum[:])
	// Use AWS SDK presigned PUT? Wait: sign manually via http request with sigv4-style mismatch using real header signing.
	// Simplest: sign a request with X-Amz-Content-Sha256 = badHashHex by using PresignPutObject? Even cleaner:
	// AWS SDK signs real SHA-256 of `goodBody` when we pass a reader, wait - we can replace Body in a custom RoundTripper!
	tamperClient := s3.NewFromConfig(aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider(env.rwAK, env.rwSK, ""),
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodPut {
					tampered := []byte("tampered!-content") // exact same length!
					req.Body = io.NopCloser(bytes.NewReader(tampered))
					req.ContentLength = int64(len(tampered))
				}
				return http.DefaultTransport.RoundTrip(req)
			}),
		},
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(env.s3HTTP.URL)
		o.UsePathStyle = true
	})
	_ = presigner
	_ = badHashHex
	if _, err := tamperClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("tampered.txt"),
		Body:   bytes.NewReader(goodBody),
	}); err == nil || !strings.Contains(err.Error(), "XAmzContentSHA256Mismatch") {
		t.Fatalf("expected XAmzContentSHA256Mismatch on tampered PUT, got: %v", err)
	}
	// Ensure tampered object was not left behind
	psClient := newS3Client(env.s3HTTP.URL, env.rwAK, env.rwSK, true, "")
	if _, err := psClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("tampered.txt"),
	}); err == nil {
		t.Fatal("tampered object must not exist after SHA-256 mismatch")
	}

	// 2. Empty global CORS origins must NOT reflect arbitrary Origin
	env.s3Srv.UpdateRuntimeSettings("us-east-1", env.cfg.S3BaseDomains, nil)
	optReq, _ := http.NewRequest(http.MethodOptions, env.s3HTTP.URL+"/media", nil)
	optReq.Header.Set("Origin", "https://evil.example.com")
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = optResp.Body.Close()
	if got := optResp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty ACAO when global CORS is empty, got %q", got)
	}

	// 3. Trusted proxy X-Forwarded-Proto: https sets Secure cookie flag; password change revokes old token
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secretpass"})
	loginReq, _ := http.NewRequest(http.MethodPost, env.admHTTP.URL+"/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Forwarded-Proto", "https") // test server peer is 127.0.0.1 (trusted)
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	var loginData struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginData)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != 200 || loginData.Token == "" {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	foundSecure := false
	for _, c := range loginResp.Cookies() {
		if c.Name == "kumafs_session" && c.Secure {
			foundSecure = true
		}
	}
	if !foundSecure {
		t.Fatal("expected Secure flag on kumafs_session cookie behind trusted HTTPS proxy")
	}

	// Change password -> oldToken must immediately return 401; newToken stays valid
	cpBody, _ := json.Marshal(map[string]string{"current_password": "secretpass", "new_password": "newsecretpass"})
	cpReq, _ := http.NewRequest(http.MethodPut, env.admHTTP.URL+"/api/v1/auth/password", bytes.NewReader(cpBody))
	cpReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	cpReq.Header.Set("Content-Type", "application/json")
	cpResp, err := http.DefaultClient.Do(cpReq)
	if err != nil {
		t.Fatal(err)
	}
	var cpData struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(cpResp.Body).Decode(&cpData)
	_ = cpResp.Body.Close()
	if cpResp.StatusCode != 200 || cpData.Token == "" {
		t.Fatalf("change password failed: %d", cpResp.StatusCode)
	}

	oldMeReq, _ := http.NewRequest(http.MethodGet, env.admHTTP.URL+"/api/v1/auth/me", nil)
	oldMeReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	oldMeResp, err := http.DefaultClient.Do(oldMeReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = oldMeResp.Body.Close()
	if oldMeResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for old token after password change, got %d", oldMeResp.StatusCode)
	}

	newMeReq, _ := http.NewRequest(http.MethodGet, env.admHTTP.URL+"/api/v1/auth/me", nil)
	newMeReq.Header.Set("Authorization", "Bearer "+cpData.Token)
	newMeResp, err := http.DefaultClient.Do(newMeReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = newMeResp.Body.Close()
	if newMeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for rotated token after password change, got %d", newMeResp.StatusCode)
	}

	// 4. Login rate limiting -> 429 with Retry-After after burst (15) is exhausted
	saw429 := false
	for i := 0; i < 20; i++ {
		badBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
		r, err := http.Post(env.admHTTP.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(badBody))
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			if r.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected 429 Too Many Requests when login rate limit exceeded")
	}

	// 5. Prefix-restricted RBAC must NOT leak sibling keys/prefixes in ListObjectsV2, List, or ListMultipartUploads
	adm, err := env.st.GetAdminUser(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pxCred := &store.Credential{
		ID:          "cred-pixiv",
		OwnerID:     adm.ID,
		Name:        "pixiv-only",
		AccessKey:   "KUMAPIXIVKEY1234",
		SecretKey:   "pixiv-super-secret-key-0123456789abc",
		Protocols:   []string{"s3", "webdav"},
		Permissions: []store.BucketRule{{Bucket: "media", Prefix: "pixiv", Access: "readwrite"}},
		Enabled:     true,
	}
	if err := env.st.CreateCredential(ctx, pxCred); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"pixiv/ok.png", "pixiv-evil/secret.png", "other/secret.png"} {
		if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("media"),
			Key:    aws.String(k),
			Body:   strings.NewReader("data"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := psClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("media"),
		Key:    aws.String("pixiv-evil/mp.bin"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := psClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("media"),
		Key:    aws.String("pixiv/mp.bin"),
	}); err != nil {
		t.Fatal(err)
	}

	pxS3 := newS3Client(env.s3HTTP.URL, pxCred.AccessKey, pxCred.SecretKey, true, "")
	for _, pref := range []string{"", "pixiv"} {
		res, err := pxS3.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String("media"),
			Prefix: aws.String(pref),
		})
		if err != nil {
			t.Fatalf("ListObjectsV2(prefix=%q) failed: %v", pref, err)
		}
		if len(res.Contents) != 1 || aws.ToString(res.Contents[0].Key) != "pixiv/ok.png" {
			t.Fatalf("ListObjectsV2(prefix=%q) leaked sibling keys: %+v", pref, res.Contents)
		}
	}
	dlmRes, err := pxS3.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String("media"),
		Delimiter: aws.String("/"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dlmRes.CommonPrefixes) != 1 || aws.ToString(dlmRes.CommonPrefixes[0].Prefix) != "pixiv/" {
		t.Fatalf("ListObjectsV2(delimiter=/) leaked sibling prefixes: %+v", dlmRes.CommonPrefixes)
	}
	mpRes, err := pxS3.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
		Bucket: aws.String("media"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mpRes.Uploads) != 1 || aws.ToString(mpRes.Uploads[0].Key) != "pixiv/mp.bin" {
		t.Fatalf("ListMultipartUploads leaked sibling uploads: %+v", mpRes.Uploads)
	}

	// 6. Suffix range on 0-byte file must return 416 InvalidRange (never 206 bytes 0--1/0)
	if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("empty.txt"),
		Body:   bytes.NewReader(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := psClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("media"),
		Key:    aws.String("empty.txt"),
		Range:  aws.String("bytes=-10"),
	}); err == nil || (!strings.Contains(err.Error(), "InvalidRange") && !strings.Contains(err.Error(), "416")) {
		t.Fatalf("expected 416 InvalidRange for suffix range on 0-byte file, got %v", err)
	}

	// 7. Moving a directory into itself must be rejected
	if err := env.router.Mkdir(ctx, nil, "media", "selfdir"); err != nil {
		t.Fatal(err)
	}
	if err := env.router.Move(ctx, nil, "media", "selfdir", "media", "selfdir/sub"); err == nil {
		t.Fatal("expected error moving directory into its own subdirectory")
	}

	// 8. Oversized unauthenticated auth JSON body must be rejected (MaxBytesReader)
	bigPayload := `{"username":"admin","password":"` + strings.Repeat("a", 80*1024) + `"}`
	bigResp, err := http.Post(env.admHTTP.URL+"/api/v1/auth/login", "application/json", strings.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusBadRequest && bigResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 400/429 for oversized login JSON body, got %d", bigResp.StatusCode)
	}

	// 9. Explorer server-side pagination, search, and cache invalidation
	for _, name := range []string{"pg-a.txt", "pg-b.txt", "pg-c.txt", "find-me.txt"} {
		if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("media"),
			Key:    aws.String("paged/" + name),
			Body:   strings.NewReader("ok"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	expGet := func(qs string) (entries []backend.EntryMeta, total int, code int) {
		r, _ := http.NewRequest(http.MethodGet, env.admHTTP.URL+"/api/v1/explorer/media?"+qs, nil)
		r.Header.Set("Authorization", "Bearer "+cpData.Token)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Entries []backend.EntryMeta `json:"entries"`
			Total   int                 `json:"total"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return out.Entries, out.Total, resp.StatusCode
	}
	e1, tot1, c1 := expGet("path=paged&page=1&page_size=2")
	e2, tot2, c2 := expGet("path=paged&page=2&page_size=2")
	if c1 != 200 || c2 != 200 || tot1 != 4 || tot2 != 4 || len(e1) != 2 || len(e2) != 2 || e1[0].Name == e2[0].Name {
		t.Fatalf("explorer pagination mismatch: p1=%v/%d p2=%v/%d", e1, tot1, e2, tot2)
	}
	eSearch, totS, cS := expGet("path=paged&q=FIND-ME")
	if cS != 200 || totS != 1 || len(eSearch) != 1 || eSearch[0].Name != "find-me.txt" {
		t.Fatalf("explorer search mismatch: got=%+v total=%d code=%d", eSearch, totS, cS)
	}
	delReq, _ := http.NewRequest(http.MethodDelete, env.admHTTP.URL+"/api/v1/explorer/media?path=paged/find-me.txt", nil)
	delReq.Header.Set("Authorization", "Bearer "+cpData.Token)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != 200 {
		t.Fatalf("explorer delete failed: %d", delResp.StatusCode)
	}
	_, totAfterDel, _ := expGet("path=paged&page=1&page_size=10")
	if totAfterDel != 3 {
		t.Fatalf("expected explorer cache invalidated after delete (total=3), got %d", totAfterDel)
	}

	// 10. S3 ListObjectsV2 pagination with encoding-type=url on keys containing spaces
	for _, k := range []string{"spaces/file one.txt", "spaces/file two.txt", "spaces/file three.txt"} {
		if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("media"),
			Key:    aws.String(k),
			Body:   strings.NewReader("sp"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	var contTok *string
	seen := make(map[string]bool)
	for iter := 0; iter < 5; iter++ {
		out, err := psClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String("media"),
			Prefix:            aws.String("spaces/"),
			EncodingType:      types.EncodingTypeUrl,
			MaxKeys:           aws.Int32(1),
			ContinuationToken: contTok,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2 space-key page %d failed: %v", iter, err)
		}
		for _, obj := range out.Contents {
			seen[aws.ToString(obj.Key)] = true
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		contTok = out.NextContinuationToken
	}
	if len(seen) != 3 {
		t.Fatalf("expected 3 unique space-containing keys across paginated ListObjectsV2, got %d: %+v", len(seen), seen)
	}

	// 11. WebAdmin index.html must disable caching so upgrades behind Cloudflare never serve stale SPA bundles
	idxResp, err := http.Get(env.admHTTP.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = idxResp.Body.Close()
	if cc := idxResp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected no-store Cache-Control on index.html, got %q", cc)
	}
}

func TestS3ContentTypeAndSafeSniffing(t *testing.T) {
	ctx := context.Background()
	env := setupTestEnv(t)
	psClient := newS3Client(env.s3HTTP.URL, env.rwAK, env.rwSK, true, "")

	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")
	htmlBytes := []byte("<!DOCTYPE html><html><body>hi</body></html>")
	cases := []struct {
		key    string
		body   []byte
		wantCT string
	}{
		{"clip.mp4", []byte("fake-mp4-data"), "video/mp4"},
		{"pic.png", pngBytes, "image/png"},
		{"noext-image", pngBytes, "image/png"},
		{"noext-html", htmlBytes, "application/octet-stream"},
	}

	for _, tc := range cases {
		if _, err := psClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket:      aws.String("media"),
			Key:         aws.String(tc.key),
			Body:        bytes.NewReader(tc.body),
			ContentType: aws.String("application/octet-stream"),
		}); err != nil {
			t.Fatalf("PutObject %s failed: %v", tc.key, err)
		}
	}

	for _, tc := range cases {
		getOut, err := psClient.GetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String("media"),
			Key:    aws.String(tc.key),
		})
		if err != nil {
			t.Fatalf("GetObject %s failed: %v", tc.key, err)
		}
		gotBody, _ := io.ReadAll(getOut.Body)
		_ = getOut.Body.Close()
		if !bytes.Equal(gotBody, tc.body) {
			t.Fatalf("GetObject %s body mismatch: got %d bytes want %d bytes", tc.key, len(gotBody), len(tc.body))
		}
		if gotCT := aws.ToString(getOut.ContentType); gotCT != tc.wantCT {
			t.Fatalf("GetObject %s Content-Type = %q, want %q", tc.key, gotCT, tc.wantCT)
		}
		if tc.key == "clip.mp4" || tc.key == "pic.png" {
			headOut, herr := psClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String("media"),
				Key:    aws.String(tc.key),
			})
			if herr != nil {
				t.Fatalf("HeadObject %s failed: %v", tc.key, herr)
			}
			if gotCT := aws.ToString(headOut.ContentType); gotCT != tc.wantCT {
				t.Fatalf("HeadObject %s Content-Type = %q, want %q", tc.key, gotCT, tc.wantCT)
			}
		}
	}
}

func TestS3DeletePrunesEmptyDirectoriesAndRespectsPrefixRBAC(t *testing.T) {
	ctx := context.Background()
	env := setupTestEnv(t)
	mountRoot := filepath.Join(env.baseDir, "storage", "sub")
	s3c := newS3Client(env.s3HTTP.URL, env.rwAK, env.rwSK, true, "")

	mustExist := func(rel string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(mountRoot, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected %q to exist, err=%v", rel, err)
		}
	}
	mustGone := func(rel string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(mountRoot, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("expected %q to be pruned, err=%v", rel, err)
		}
	}

	// 1 & 2. Single DeleteObject prunes empty ancestors up to mount root (keeping non-empty parents and mount root)
	for _, k := range []string{"deep/2026/12/30/a.txt", "deep/2026/12/other.txt"} {
		if _, err := s3c.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("media"), Key: aws.String(k), Body: strings.NewReader("v"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s3c.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("media"), Key: aws.String("deep/2026/12/30/a.txt"),
	}); err != nil {
		t.Fatal(err)
	}
	mustGone("deep/2026/12/30")
	mustExist("deep/2026/12")

	if _, err := s3c.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("media"), Key: aws.String("deep/2026/12/other.txt"),
	}); err != nil {
		t.Fatal(err)
	}
	mustGone("deep/2026/12")
	mustGone("deep/2026")
	mustGone("deep")
	mustExist("")

	// 3. Batch DeleteObjects prunes all emptied branches cleanly
	for _, k := range []string{"batch/x/1.txt", "batch/x/2.txt", "batch/y/3.txt"} {
		if _, err := s3c.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("media"), Key: aws.String(k), Body: strings.NewReader("b"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s3c.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("media"),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("batch/x/1.txt")},
			{Key: aws.String("batch/x/2.txt")},
			{Key: aws.String("batch/y/3.txt")},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	mustGone("batch/x")
	mustGone("batch/y")
	mustGone("batch")

	// 4. Trailing-slash directory marker PutObject + DeleteObject removes empty directory
	if _, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"), Key: aws.String("emptydir/"), Body: bytes.NewReader(nil),
	}); err != nil {
		t.Fatal(err)
	}
	mustExist("emptydir")
	if _, err := s3c.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("media"), Key: aws.String("emptydir/"),
	}); err != nil {
		t.Fatal(err)
	}
	mustGone("emptydir")

	// 5. Prefix-restricted RBAC credential stops pruning at its prefix boundary (does not delete ancestor tenant/)
	adm, err := env.st.GetAdminUser(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pxCred := &store.Credential{
		ID:          "cred-prune-px",
		OwnerID:     adm.ID,
		Name:        "prune-prefix",
		AccessKey:   "AKPRUNE01",
		SecretKey:   "SKPRUNE01SECRET",
		Protocols:   []string{"s3"},
		Permissions: []store.BucketRule{{Bucket: "media", Prefix: "tenant/sub", Access: "readwrite"}},
		Enabled:     true,
	}
	if err := env.st.CreateCredential(ctx, pxCred); err != nil {
		t.Fatal(err)
	}
	pxClient := newS3Client(env.s3HTTP.URL, pxCred.AccessKey, pxCred.SecretKey, true, "")
	if _, err := pxClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"), Key: aws.String("tenant/sub/a/file.txt"), Body: strings.NewReader("p"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pxClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("media"), Key: aws.String("tenant/sub/a/file.txt"),
	}); err != nil {
		t.Fatal(err)
	}
	mustGone("tenant/sub/a")
	mustGone("tenant/sub")
	mustExist("tenant")

	// 6. WebDAV single-file delete preserves parent empty directory (POSIX semantics)
	if _, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("media"), Key: aws.String("davkeep/only.txt"), Body: strings.NewReader("d"),
	}); err != nil {
		t.Fatal(err)
	}
	delReq, _ := http.NewRequest(http.MethodDelete, env.davHTTP.URL+"/media/davkeep/only.txt", nil)
	delReq.SetBasicAuth(env.rwAK, env.rwSK)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for WebDAV delete, got %d", delResp.StatusCode)
	}
	mustGone("davkeep/only.txt")
	mustExist("davkeep")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
