package backend

import "testing"

func TestResolveContentType(t *testing.T) {
	cases := []struct {
		provided string
		filename string
		want     string
	}{
		{"", "movie.mp4", "video/mp4"},
		{"application/octet-stream", "clip.WEBM", "video/webm"},
		{"binary/octet-stream", "dir/video.mov", "video/quicktime"},
		{"application/force-download", "a/b/ep.mkv", "video/x-matroska"},
		{"application/octet-stream; charset=binary", "pic.png", "image/png"},
		{"", "photo.webp", "image/webp"},
		{"", "hdr.avif", "image/avif"},
		{"application/octet-stream", "track.mp3", "audio/mpeg"},
		{"", "doc.pdf", "application/pdf"},
		{"image/jpeg", "noext", "image/jpeg"},
		{"video/mp4", "renamed.bin", "video/mp4"},
		{"", "unknown.customext123", "application/octet-stream"},
	}
	for _, tc := range cases {
		if got := ResolveContentType(tc.provided, tc.filename); got != tc.want {
			t.Errorf("ResolveContentType(%q, %q) = %q, want %q", tc.provided, tc.filename, got, tc.want)
		}
	}
}
