package s3api

import "testing"

func TestExtractBucketAndKey(t *testing.T) {
	domains := sortDomainsLongestFirst([]string{"s3.example.com", "sub.s3.example.com", "s3.localhost"})

	tests := []struct {
		host      string
		path      string
		wantB     string
		wantK     string
		wantVHost bool
	}{
		// Virtual-Hosted Style
		{"anime.s3.example.com", "/ep01.mkv", "anime", "ep01.mkv", true},
		{"anime.s3.example.com:9000", "/folder/ep02.mkv", "anime", "folder/ep02.mkv", true},
		{"media.sub.s3.example.com", "/a/b.txt", "media", "a/b.txt", true},
		{"my-bucket.s3.localhost:9000", "/", "my-bucket", "", true},
		{"ANIME.S3.EXAMPLE.COM.", "/file.bin", "anime", "file.bin", true},
		// Path-Style fallback (exact base domain or IP/other host)
		{"s3.example.com", "/anime/ep01.mkv", "anime", "ep01.mkv", false},
		{"s3.example.com:9000", "/", "", "", false},
		{"127.0.0.1:9000", "/default/hello.txt", "default", "hello.txt", false},
		{"localhost:9000", "/bucket-a", "bucket-a", "", false},
	}

	for _, tc := range tests {
		b, k, vh := ExtractBucketAndKey(tc.host, tc.path, domains)
		if b != tc.wantB || k != tc.wantK || vh != tc.wantVHost {
			t.Errorf("ExtractBucketAndKey(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.host, tc.path, b, k, vh, tc.wantB, tc.wantK, tc.wantVHost)
		}
	}
}
