//go:build !linux || (!amd64 && !arm64)

package publish

func switchLive(stage, live, backup string) error { return renameLive(stage, live, backup) }
