package backend

import (
	"mime"
	"path"
	"strings"
)

var builtinMIMETypes = map[string]string{
	// Images
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".png":  "image/png",
	".gif":  "image/gif",
	".webp": "image/webp",
	".avif": "image/avif",
	".bmp":  "image/bmp",
	".ico":  "image/x-icon",
	".svg":  "image/svg+xml",
	".tif":  "image/tiff",
	".tiff": "image/tiff",
	".heic": "image/heic",
	".heif": "image/heif",
	".jxl":  "image/jxl",
	".apng": "image/apng",

	// Video
	".mp4":  "video/mp4",
	".m4v":  "video/mp4",
	".webm": "video/webm",
	".mov":  "video/quicktime",
	".mkv":  "video/x-matroska",
	".avi":  "video/x-msvideo",
	".wmv":  "video/x-ms-wmv",
	".flv":  "video/x-flv",
	".ogv":  "video/ogg",
	".ts":   "video/mp2t",
	".m3u8": "application/vnd.apple.mpegurl",
	".3gp":  "video/3gpp",
	".mpeg": "video/mpeg",
	".mpg":  "video/mpeg",

	// Audio
	".mp3":  "audio/mpeg",
	".m4a":  "audio/mp4",
	".aac":  "audio/aac",
	".ogg":  "audio/ogg",
	".oga":  "audio/ogg",
	".opus": "audio/opus",
	".wav":  "audio/wav",
	".flac": "audio/flac",
	".weba": "audio/webm",
	".mid":  "audio/midi",
	".midi": "audio/midi",

	// Docs / Text / Web / Fonts / Archives
	".pdf":   "application/pdf",
	".txt":   "text/plain; charset=utf-8",
	".log":   "text/plain; charset=utf-8",
	".srt":   "text/plain; charset=utf-8",
	".ass":   "text/plain; charset=utf-8",
	".ssa":   "text/plain; charset=utf-8",
	".md":    "text/markdown; charset=utf-8",
	".vtt":   "text/vtt; charset=utf-8",
	".json":  "application/json",
	".xml":   "application/xml",
	".csv":   "text/csv; charset=utf-8",
	".yaml":  "application/yaml",
	".yml":   "application/yaml",
	".css":   "text/css; charset=utf-8",
	".js":    "application/javascript; charset=utf-8",
	".mjs":   "application/javascript; charset=utf-8",
	".wasm":  "application/wasm",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".otf":   "font/otf",
	".zip":   "application/zip",
	".gz":    "application/gzip",
	".7z":    "application/x-7z-compressed",
	".rar":   "application/vnd.rar",
	".tar":   "application/x-tar",
}

// IsGenericContentType reports whether ct is empty or a generic binary/download placeholder.
func IsGenericContentType(ct string) bool {
	base := strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(base, ';'); semi >= 0 {
		base = strings.TrimSpace(base[:semi])
	}
	switch base {
	case "", "application/octet-stream", "binary/octet-stream", "application/force-download", "application/download":
		return true
	default:
		return false
	}
}

// ResolveContentType preserves explicit non-generic MIME types and falls back to
// a built-in extension map (independent of host /etc/mime.types) and mime.TypeByExtension.
func ResolveContentType(provided, filename string) string {
	if !IsGenericContentType(provided) {
		return strings.TrimSpace(provided)
	}
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(filename, "\\", "/")))
	if ext != "" {
		if ct, ok := builtinMIMETypes[ext]; ok {
			return ct
		}
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}
